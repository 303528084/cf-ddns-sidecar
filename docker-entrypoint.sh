#!/bin/sh
# 容器入口：先以 root 修正数据目录和备份目录的所有权，再降权到 app 用户运行主程序。
#
# 为什么必须这么做：
#   /app/data 是挂载进来的 NAS 宿主机目录，它的属主和 ACL 由飞牛决定，
#   不受镜像控制。如果直接用非 root 用户启动，会出现
#     mkdir /app/data/cfnb: permission denied
#     open /app/data/.cfddns-xxx: permission denied
#   这两个报错分别对应「测速」和「保存设置」失败。
#
# 备份目录为什么也要管（v1.4.1 补的）：
#   真机 2026-11-17 19:51 打出了
#     [警告] 备份目录 /app/backup 在，但容器里写不进去（权限或只读挂载）
#   数据目录一切正常、只有备份目录写不进去，差别就在这段代码——以前只 chown 了
#   /app/data。备份目录的权限全靠宿主机脚本 cmd/main 去改，而那个脚本是用
#   package 用户跑的：目录一旦属于 root（上一版留下来的、或者平台建的），
#   package 用户 chown/chmod 都改不动，于是「目录在、就是写不进去」。
#   容器内的 root 能改——对挂载点 chown 会直接作用到宿主机上的真实目录。
#
# 权限处理只针对目录本身，不改用户自己放进去的其他文件内容。
set -e

DATA_DIR="${CFDDNS_DATA_DIR:-/app/data}"
BACKUP_DIR="${CFDDNS_BACKUP_DIR:-/app/backup}"
APP_BIN="/usr/local/bin/cf-ddns-sidecar"

# 先建目录，.package-gid 才可能已经在里面。
mkdir -p "$DATA_DIR" 2>/dev/null || true

# 生命周期脚本（飞牛以 package 用户运行）会把它的组 GID 写进 .package-gid。
# 有它时数据目录用 app:package 2770：容器里的 app 和宿主脚本都能写，同机
# 其他用户进不来；没有它时用 0700 / 0600，只给 app 自己（见下面的权限段）。
PKG_GID=""
PKG_GROUP=""
if [ -f "$DATA_DIR/.package-gid" ]; then
    PKG_GID="$(head -n 1 "$DATA_DIR/.package-gid" 2>/dev/null | tr -cd '0-9')"
fi
if [ -n "$PKG_GID" ] && [ "$PKG_GID" != "0" ]; then
    PKG_GROUP="$(awk -F: -v gid="$PKG_GID" '$3 == gid { print $1; exit }' /etc/group 2>/dev/null)"
    if [ -z "$PKG_GROUP" ]; then
        addgroup -g "$PKG_GID" cfddns-package >/dev/null 2>&1 || true
        PKG_GROUP="$(awk -F: -v gid="$PKG_GID" '$3 == gid { print $1; exit }' /etc/group 2>/dev/null)"
    fi
    # 组没建出来就按「没有 package 组」处理，不能出现「文件 0640 但 app 不在组里」。
    [ -n "$PKG_GROUP" ] || PKG_GID=""
fi

if [ "$(id -u)" != "0" ]; then
    # 用户显式指定了 --user，尊重它，不再尝试改权限
    exec "$APP_BIN" "$@"
fi

# 权限只有两档，都不给「其他人」：
#   · 有 package 组（.package-gid）：2770 / 0640。宿主生命周期脚本以 package
#     用户读写 ddns.env 和后台密码，组权限是它工作的前提；
#   · 没有：0700 / 0600，只有容器里的 app 能进。
# 以前没有 package 组时退到 0777、chown 失败时退到 0644，等于把四家密钥和后台
# 密码交给同机任意用户（还能替换 config.json 和 cfnb/main.py）。现在只收紧、
# 不放宽：收不住就报错，确认 app 写不进去时直接停下。
if [ -n "$PKG_GID" ]; then
    DATA_OWNER="app:$PKG_GID"
    DIR_MODE=2770
    SECRET_MODE=0640
else
    DATA_OWNER="app:app"
    DIR_MODE=0700
    SECRET_MODE=0600
fi

# 和最后 exec 用的是同一个身份，否则「检查通过、运行却写不进去」。
run_as_app() {
    if [ -n "$PKG_GROUP" ]; then
        su-exec app:"$PKG_GROUP" "$@"
    else
        su-exec app:app "$@"
    fi
}

chown_ok=0
if chown -R "$DATA_OWNER" "$DATA_DIR" 2>/dev/null; then
    chown_ok=1
fi
if [ "$chown_ok" != "1" ]; then
    echo "[错误] 无法修改 $DATA_DIR 的属主（只读挂载、NFS root-squash 都会这样）。" >&2
    echo "       已保持 $DIR_MODE，不再放开到 0777；下面会确认 app 用户是否还能写入。" >&2
fi

if ! chmod "$DIR_MODE" "$DATA_DIR" 2>/dev/null; then
    echo "[错误] 无法把 $DATA_DIR 的权限设为 $DIR_MODE，请检查挂载是否可写。" >&2
fi

# 含密钥/密码的三个文件单独收紧：有 package 组时 0640（app 属主 + package 组读），
# 没有时 0600（仅 app）。改不动也要说出来，不能静默留着旧权限。
for f in ddns.env config.json dashboard-password; do
    [ -f "$DATA_DIR/$f" ] || continue
    chmod "$SECRET_MODE" "$DATA_DIR/$f" 2>/dev/null \
        || echo "[错误] 无法收紧 $DATA_DIR/$f 的权限（应为 $SECRET_MODE）。" >&2
done

# 收紧之后必须确认 app 真的能写：属主没对齐时这一步会失败，那就直接停下，
# 而不是启动一个「配置永远保存失败、日志里只有 permission denied」的容器。
if ! run_as_app sh -c 'test -w "$0"' "$DATA_DIR" 2>/dev/null; then
    echo "[错误] 数据目录 $DATA_DIR 对容器内 app 用户不可写，配置无法保存。" >&2
    echo "       请把挂载目录的属主改为 1000:1000（或 .package-gid 里的 GID）后重启。" >&2
    exit 1
fi

# —— 旧备份搬迁（v1.6.3）——
#
# v1.6.2 及更早的备份在 /var/apps/<app>-backup（应用目录的**兄弟**）；
# v1.6.3 起改到数据根目录下的 backup 子目录。换了挂载源，新位置天然是空的，
# 老位置那几份就成了孤儿——**不是丢数据**（config.json 还在数据目录里），
# 但下一次升级的窗口里就没有安全网了。
#
# 为什么这段必须写在这里、不能写进 cmd/*：
# 真机日志证明飞牛对 Docker 应用做覆盖升级时**不执行任何宿主机生命周期脚本**
# （cmd/main 和 upgrade_init 都没跑，唯一跑起来的是点「应用设置」触发的
# config_callback）。写在 cmd/* 里等于写在永远不会被调用的地方。
# 容器入口是唯一每次启动都一定执行的地方。
#
# 两个刻意的限制：
#   · 只在「新位置一份都没有」时才搬——新位置已经有备份说明搬过了，
#     再搬一次会把老的盖掉，等于用旧配置覆盖新配置；
#   · 老目录只读挂载、搬完不删——留作回退点。
LEGACY_BACKUP_DIR="${CFDDNS_LEGACY_BACKUP_DIR:-/app/legacy-backup}"
mkdir -p "$BACKUP_DIR" 2>/dev/null || true
if [ -d "$BACKUP_DIR" ] && [ -d "$LEGACY_BACKUP_DIR" ]; then
    if ! ls -d "$BACKUP_DIR"/[0-9]*-[0-9]* >/dev/null 2>&1; then
        if ls -d "$LEGACY_BACKUP_DIR"/[0-9]*-[0-9]* >/dev/null 2>&1; then
            if cp -a "$LEGACY_BACKUP_DIR"/. "$BACKUP_DIR"/ 2>/dev/null; then
                echo "[信息] 已把旧位置的备份搬到新位置：$LEGACY_BACKUP_DIR -> $BACKUP_DIR" >&2
            else
                echo "[警告] 旧备份搬不过来（$LEGACY_BACKUP_DIR -> $BACKUP_DIR），" \
                     "下一次升级暂时没有安全网，请把这一行发我。" >&2
            fi
        fi
    fi
fi

# —— 备份目录（v1.4.1）——
#
# 跟数据目录同一套逻辑，但有一处刻意不同：**不把里面的文件放开权限**。
# 备份里放的是配置副本（含密钥），只需要目录本身可写就够了；文件保持
# writeSnapshot 写下的原权限（敏感文件 0600，标记文件 0644）。
mkdir -p "$BACKUP_DIR" 2>/dev/null || true
if [ -d "$BACKUP_DIR" ]; then
    # 备份写不进去只影响「下一次升级有没有安全网」，不拦启动；但同样不放开
    # 到 0777——里面是 config.json 和 ddns.env 的完整副本。
    if ! chown -R "$DATA_OWNER" "$BACKUP_DIR" 2>/dev/null; then
        echo "[警告] 无法修改 $BACKUP_DIR 的属主；权限保持 $DIR_MODE，不再放开。" >&2
    fi
    if ! chmod "$DIR_MODE" "$BACKUP_DIR" 2>/dev/null; then
        echo "[警告] 无法设置 $BACKUP_DIR 的权限（应为 $DIR_MODE）。" >&2
    fi
    if ! run_as_app sh -c 'test -w "$0"' "$BACKUP_DIR" 2>/dev/null; then
        echo "[警告] 备份目录 $BACKUP_DIR 对 app 用户不可写，本次启动后不会产生备份。" >&2
    fi
fi

run_as_app "$APP_BIN" "$@"
