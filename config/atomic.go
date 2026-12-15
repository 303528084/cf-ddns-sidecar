package config

import "os"

// renameFile 是 os.Rename 的间接引用，只为测试能模拟「改名失败」。
// 生产路径就是 os.Rename；把它抽出来，才能验证失败时旧文件/旧备份没被破坏。
var renameFile = os.Rename
