// 生成 Windows 资源 rsrc_windows_amd64.syso (图标 + VERSIONINFO + manifest) 的小工具。
// 独立 module: 不进主程序的依赖。用法见 main.go / scripts/build-all.sh。
module juheproxy/scripts/winres

go 1.21

require github.com/tc-hib/winres v0.1.5

require (
	github.com/nfnt/resize v0.0.0-20180221191011-83c6a9932646 // indirect
	golang.org/x/image v0.0.0-20201208152932-35266b937fa6 // indirect
)

// winres 要的 x/image 老版本只用于图片缩放(本工具不用); 换成本机模块缓存里已有的 v0.5.0, 可离线构建。
replace golang.org/x/image v0.0.0-20201208152932-35266b937fa6 => golang.org/x/image v0.5.0
