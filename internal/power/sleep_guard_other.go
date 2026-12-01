//go:build !darwin

package power

type SleepGuard struct{}

func NewSleepGuard() *SleepGuard { return &SleepGuard{} }
func (g *SleepGuard) Acquire()       {}
func (g *SleepGuard) Release()       {}
func (g *SleepGuard) IsActive() bool { return false }
