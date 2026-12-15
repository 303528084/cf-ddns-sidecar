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
# 其他用户进不来；没有它时退回旧的 0777 兼容模式，避免老安装升级后写不进配置。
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
    # 组没建出来就退回兼容模式，不能出现「文件 0640 但 app 不在组里」。
    [ -n "$PKG_GROUP" ] || PKG_GID=""
fi

if [ "$(id -u)" != "0" ]; then
    # 用户显式指定了 --user，尊重它，不再尝试改权限
    exec "$APP_BIN" "$@"
fi

chown_ok=0
if [ -n "$PKG_GID" ]; then
    if chown -R app:"$PKG_GID" "$DATA_DIR" 2>/dev/null; then
        chown_ok=1
    fi
else
    if chown -R app:app "$DATA_DIR" 2>/dev/null; then
        chown_ok=1
    fi
fi
if [ "$chown_ok" != "1" ]; then
    echo "[警告] 无法修改 $DATA_DIR 的属主，配置可能保存失败。" >&2
    echo "       请检查该目录是否挂载为可写（不要只读挂载）。" >&2
fi

# 有 package 组时用 2770(setgid)：app 是属主可写，package 组可写，
# 新文件自动继承 package 组；其他用户不能进入或替换文件。
# 没有 package 组时退回旧的 0777 兼容模式。
if [ -n "$PKG_GID" ]; then
    chmod 2770 "$DATA_DIR" 2>/dev/null || true
else
    chmod 0777 "$DATA_DIR" 2>/dev/null || true
fi

# 含密钥/密码的三个文件单独收紧权限。
# 有 package 组时 0640（app 属主 + package 组），生命周期脚本能读；
# 没有时 0600（仅 app）。属主改不动说明文件还是 root 的，只能 0644。
for f in ddns.env config.json dashboard-password; do
    [ -f "$DATA_DIR/$f" ] || continue
    if [ "$chown_ok" = "1" ]; then
        if [ -n "$PKG_GID" ]; then
            chmod 0640 "$DATA_DIR/$f" 2>/dev/null || true
        else
            chmod 0600 "$DATA_DIR/$f" 2>/dev/null || true
        fi
    else
        chmod 0644 "$DATA_DIR/$f" 2>/dev/null || true
    fi
done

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
    if [ -n "$PKG_GID" ]; then
        if chown -R app:"$PKG_GID" "$BACKUP_DIR" 2>/dev/null; then
            chmod 2770 "$BACKUP_DIR" 2>/dev/null || true
        else
            chmod 0777 "$BACKUP_DIR" 2>/dev/null || true
            echo "[警告] 无法修改 $BACKUP_DIR 的属主，已尝试开放写权限。" >&2
        fi
    elif chown -R app:app "$BACKUP_DIR" 2>/dev/null; then
        chmod 0755 "$BACKUP_DIR" 2>/dev/null || true
    else
        # 属主改不动（目录属于宿主机上别的用户，且连容器内 root 都没权限，
        # 比如 root-squash 的 NFS）→ 放开写权限当兜底。
        # 宁可权限宽一点，也不要让「每次保存都备不了份」这件事安静发生。
        chmod 0777 "$BACKUP_DIR" 2>/dev/null || true
        echo "[警告] 无法修改 $BACKUP_DIR 的属主，已尝试开放写权限。" >&2
    fi
fi

if [ -n "$PKG_GROUP" ]; then
    exec su-exec app:"$PKG_GROUP" "$APP_BIN" "$@"
fi
exec su-exec app:app "$APP_BIN" "$@"
