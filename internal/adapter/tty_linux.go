//go:build linux

package adapter

import (
	"os"
	"syscall"
	"unsafe"
)

const (
	iocTCGETS     = 0x5401
	iocTCSETS     = 0x5402
	iocTIOCGWINSZ = 0x5413
)

type TTYState struct {
	termios syscall.Termios
}

func IsTerminal(fd uintptr) bool {
	var t syscall.Termios
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, iocTCGETS, uintptr(unsafe.Pointer(&t)))
	return errno == 0
}

func GetTerminalSize(fd uintptr) (cols, rows uint16, ok bool) {
	var ws winsize
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, iocTIOCGWINSZ, uintptr(unsafe.Pointer(&ws)))
	if errno != 0 || ws.Cols == 0 || ws.Rows == 0 {
		return 120, 40, false
	}
	return ws.Cols, ws.Rows, true
}

func MakeRaw(fd uintptr) (*TTYState, error) {
	var oldState syscall.Termios
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, iocTCGETS, uintptr(unsafe.Pointer(&oldState))); errno != 0 {
		return nil, errno
	}
	raw := oldState
	raw.Iflag &^= syscall.IGNBRK | syscall.BRKINT | syscall.PARMRK | syscall.ISTRIP | syscall.INLCR | syscall.IGNCR | syscall.ICRNL | syscall.IXON
	raw.Oflag &^= syscall.OPOST
	raw.Lflag &^= syscall.ECHO | syscall.ECHONL | syscall.ICANON | syscall.ISIG | syscall.IEXTEN
	raw.Cflag &^= syscall.CSIZE | syscall.PARENB
	raw.Cflag |= syscall.CS8
	raw.Cc[syscall.VMIN] = 1
	raw.Cc[syscall.VTIME] = 0

	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, iocTCSETS, uintptr(unsafe.Pointer(&raw))); errno != 0 {
		return nil, errno
	}
	return &TTYState{termios: oldState}, nil
}

func Restore(fd uintptr, state *TTYState) {
	if state == nil {
		return
	}
	_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, fd, iocTCSETS, uintptr(unsafe.Pointer(&state.termios)))
}

func ReadSingleKey() (string, error) {
	fd := os.Stdin.Fd()
	st, err := MakeRaw(fd)
	if err != nil {
		return "", err
	}
	defer Restore(fd, st)

	var buf [3]byte
	n, err := os.Stdin.Read(buf[:1])
	if err != nil || n == 0 {
		return "", err
	}
	b := buf[0]
	if b == 0x1B {
		_ = syscall.SetNonblock(int(fd), true)
		n2, _ := os.Stdin.Read(buf[1:3])
		_ = syscall.SetNonblock(int(fd), false)
		if n2 == 2 && buf[1] == '[' {
			switch buf[2] {
			case 'A':
				return "UP", nil
			case 'B':
				return "DOWN", nil
			}
		}
		return "ESC", nil
	}
	switch b {
	case '\r', '\n':
		return "ENTER", nil
	case 3:
		return "CTRL_C", nil
	default:
		return string(b), nil
	}
}
