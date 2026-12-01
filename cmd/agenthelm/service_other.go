//go:build !darwin && !linux

package main

import "fmt"

func runServiceCommand(_ []string) {
	fmt.Println("当前平台暂未内置后台服务管理器，可直接运行 `agenthelm start`。")
}
