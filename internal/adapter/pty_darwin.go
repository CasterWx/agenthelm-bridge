//go:build darwin

package adapter

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"syscall"
	"unsafe"
)

const (
	iocTIOCPTYGRANT = 0x20007454
	iocTIOCPTYUNLK  = 0x20007452
	iocTIOCPTYGNAME = 0x40807453
	iocTIOCSWINSZ   = 0x80087467
)

type winsize struct {
	Rows uint16
	Cols uint16
	X    uint16
	Y    uint16
}

// openPTY allocates a POSIX pseudo-terminal master/slave pair on macOS without CGo.
func openPTY() (master *os.File, slave *os.File, err error) {
	ptmx, err := os.OpenFile("/dev/ptmx", os.O_RDWR, 0)
	if err != nil {
		return nil, nil, err
	}
	defer func() {
		if err != nil {
			_ = ptmx.Close()
		}
	}()

	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, ptmx.Fd(), iocTIOCPTYGRANT, 0); errno != 0 {
		return nil, nil, errno
	}
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, ptmx.Fd(), iocTIOCPTYUNLK, 0); errno != 0 {
		return nil, nil, errno
	}

	var nameBuf [128]byte
	if _, _, errno := syscall.Syscall(
		syscall.SYS_IOCTL,
		ptmx.Fd(),
		iocTIOCPTYGNAME,
		uintptr(unsafe.Pointer(&nameBuf[0])),
	); errno != 0 {
		return nil, nil, errno
	}
	n := bytes.IndexByte(nameBuf[:], 0)
	if n <= 0 {
		return nil, nil, errors.New("pty: empty slave name")
	}
	slavePath := string(nameBuf[:n])

	pts, err := os.OpenFile(slavePath, os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		return nil, nil, err
	}
	return ptmx, pts, nil
}

// startCommandInPTY starts cmd attached to a freshly allocated controlling POSIX PTY.
func startCommandInPTY(cmd *exec.Cmd, cols, rows uint16) (*os.File, error) {
	ptmx, pts, err := openPTY()
	if err != nil {
		return nil, err
	}
	defer pts.Close()

	if cols > 0 && rows > 0 {
		_ = setPTYSize(ptmx, cols, rows)
	}

	cmd.Stdin = pts
	cmd.Stdout = pts
	cmd.Stderr = pts
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Setsid = true
	cmd.SysProcAttr.Setctty = true
	cmd.SysProcAttr.Ctty = 0 // fd 0 (Stdin) in the child is pts

	if err := cmd.Start(); err != nil {
		_ = ptmx.Close()
		return nil, err
	}
	return ptmx, nil
}

func setPTYSize(ptmx *os.File, cols, rows uint16) error {
	if ptmx == nil {
		return nil
	}
	ws := winsize{Rows: rows, Cols: cols}
	_, _, errno := syscall.Syscall(
		syscall.SYS_IOCTL,
		ptmx.Fd(),
		iocTIOCSWINSZ,
		uintptr(unsafe.Pointer(&ws)),
	)
	if errno != 0 {
		return errno
	}
	return nil
}
