//go:build windows

package runbook

import (
	"context"
	"errors"
	"net"
	"os"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/Daniumite/echogard-agent/internal/payload"
)

// PipeName is where the "monagent-actions" service (LocalSystem) listens.
const PipeName = `\\.\pipe\monagent-actions`

// PipeSDDL is the pipe's access list: SYSTEM and Administrators in full,
// and agentSID may read and write but not create its own pipe instance (so
// it cannot pose as the runner).
func PipeSDDL(agentSID string) string {
	// 0x12019b = FILE_GENERIC_READ | FILE_WRITE_DATA | FILE_WRITE_EA |
	// FILE_WRITE_ATTRIBUTES, without FILE_CREATE_PIPE_INSTANCE.
	return "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12019b;;;" + agentSID + ")"
}

type pipeAddr string

func (a pipeAddr) Network() string { return "pipe" }
func (a pipeAddr) String() string  { return string(a) }

// pipeConn is one connected pipe instance. The handle is overlapped, so
// os.File gives it deadlines.
type pipeConn struct {
	*os.File
	name string
}

func (c *pipeConn) LocalAddr() net.Addr  { return pipeAddr(c.name) }
func (c *pipeConn) RemoteAddr() net.Addr { return pipeAddr(c.name) }

// Close lets the other side read what was written before it is cut off.
func (c *pipeConn) Close() error {
	done := make(chan struct{})
	go func() {
		windows.FlushFileBuffers(windows.Handle(c.Fd()))
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
	}
	return c.File.Close()
}

type pipeListener struct {
	name string
	sa   *windows.SecurityAttributes

	mu     sync.Mutex
	next   windows.Handle // the instance the next Accept waits on
	closed bool
	stop   windows.Handle // event set by Close
}

// ListenPipe creates the named pipe with the given access list. It fails if
// another process already holds the name, so nobody can stand in front of
// the runner. Remote clients are refused.
func ListenPipe(name, sddl string) (net.Listener, error) {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return nil, err
	}
	l := &pipeListener{name: name, sa: &windows.SecurityAttributes{
		Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd,
	}}
	if l.stop, err = windows.CreateEvent(nil, 1, 0, nil); err != nil {
		return nil, err
	}
	if l.next, err = l.instance(true); err != nil {
		windows.CloseHandle(l.stop)
		return nil, err
	}
	return l, nil
}

func (l *pipeListener) instance(first bool) (windows.Handle, error) {
	flags := uint32(windows.PIPE_ACCESS_DUPLEX | windows.FILE_FLAG_OVERLAPPED)
	if first {
		flags |= windows.FILE_FLAG_FIRST_PIPE_INSTANCE
	}
	name, err := windows.UTF16PtrFromString(l.name)
	if err != nil {
		return 0, err
	}
	return windows.CreateNamedPipe(name, flags,
		windows.PIPE_TYPE_BYTE|windows.PIPE_READMODE_BYTE|windows.PIPE_WAIT|windows.PIPE_REJECT_REMOTE_CLIENTS,
		windows.PIPE_UNLIMITED_INSTANCES, 64<<10, 64<<10, 0, l.sa)
}

func (l *pipeListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil, net.ErrClosed
	}
	h := l.next
	l.next = 0
	l.mu.Unlock()
	if h == 0 {
		var err error
		if h, err = l.instance(false); err != nil {
			return nil, err
		}
	}
	if err := l.connect(h); err != nil {
		windows.CloseHandle(h)
		return nil, err
	}
	// Have the next instance ready before this one is handed out.
	if nh, err := l.instance(false); err == nil {
		l.mu.Lock()
		if l.closed {
			windows.CloseHandle(nh)
		} else {
			l.next = nh
		}
		l.mu.Unlock()
	}
	return &pipeConn{File: os.NewFile(uintptr(h), l.name), name: l.name}, nil
}

// connect waits for a client on h, or for Close.
func (l *pipeListener) connect(h windows.Handle) error {
	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(ev)
	ov := windows.Overlapped{HEvent: ev}
	switch err := windows.ConnectNamedPipe(h, &ov); err {
	case nil, windows.ERROR_PIPE_CONNECTED:
		return nil
	case windows.ERROR_IO_PENDING:
	default:
		return err
	}
	w, err := windows.WaitForMultipleObjects([]windows.Handle{ev, l.stop}, false, windows.INFINITE)
	if err != nil || w != windows.WAIT_OBJECT_0 {
		windows.CancelIoEx(h, &ov)
		var n uint32
		windows.GetOverlappedResult(h, &ov, &n, true)
		if err == nil {
			err = net.ErrClosed
		}
		return err
	}
	var n uint32
	return windows.GetOverlappedResult(h, &ov, &n, false)
}

func (l *pipeListener) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return nil
	}
	l.closed = true
	windows.SetEvent(l.stop)
	if l.next != 0 {
		windows.CloseHandle(l.next)
		l.next = 0
	}
	return nil
}

func (l *pipeListener) Addr() net.Addr { return pipeAddr(l.name) }

// ForwardToPipe returns a Forwarder that sends a request to the runner on
// the named pipe and waits for its result. It checks that the pipe belongs
// to a SYSTEM process before sending anything.
func ForwardToPipe(name string) Forwarder {
	return func(ctx context.Context, request, sig []byte, timeout time.Duration) (payload.RunResult, error) {
		c, err := DialPipe(ctx, name, 5*time.Second)
		if err != nil {
			return payload.RunResult{}, err
		}
		defer c.Close()
		if err := serverIsSystem(c); err != nil {
			return payload.RunResult{}, err
		}
		return exchange(ctx, c, request, sig, timeout, nil)
	}
}

// DialPipe opens the pipe, waiting up to wait while all instances are busy
// or the runner is starting.
func DialPipe(ctx context.Context, name string, wait time.Duration) (*pipeConn, error) {
	p, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(wait)
	for {
		h, err := windows.CreateFile(p, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING,
			windows.FILE_FLAG_OVERLAPPED|windows.SECURITY_SQOS_PRESENT|windows.SECURITY_IDENTIFICATION, 0)
		if err == nil {
			return &pipeConn{File: os.NewFile(uintptr(h), name), name: name}, nil
		}
		if !errors.Is(err, windows.ERROR_PIPE_BUSY) && !errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || time.Now().After(deadline) {
			return nil, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// RunnerService is the Windows service that owns the pipe.
const RunnerService = "monagent-actions"

// serverIsSystem refuses a pipe that some other process created first: the
// process at the other end must be the running monagent-actions service,
// which only an administrator can install (it runs as LocalSystem).
func serverIsSystem(c *pipeConn) error {
	var pid uint32
	if err := windows.GetNamedPipeServerProcessId(windows.Handle(c.Fd()), &pid); err != nil {
		return errors.New("cannot tell who runs the actions pipe")
	}
	return pipeOwnerOK(pid)
}

// pipeOwnerOK is a variable so tests (no service installed) can replace it.
var pipeOwnerOK = func(pid uint32) error {
	want, err := servicePID(RunnerService)
	if err != nil {
		return errors.New("the monagent-actions service is not running: " + err.Error())
	}
	if want != pid {
		return errors.New("the actions pipe is not run by the monagent-actions service; refusing to send the request")
	}
	return nil
}

// servicePID asks the service manager for a service's process id. It needs
// only the rights every account has (connect, query status).
func servicePID(name string) (uint32, error) {
	m, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return 0, err
	}
	defer windows.CloseServiceHandle(m)
	n, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, err
	}
	s, err := windows.OpenService(m, n, windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return 0, err
	}
	defer windows.CloseServiceHandle(s)
	var st windows.SERVICE_STATUS_PROCESS
	var need uint32
	if err := windows.QueryServiceStatusEx(s, windows.SC_STATUS_PROCESS_INFO, (*byte)(unsafe.Pointer(&st)), uint32(unsafe.Sizeof(st)), &need); err != nil {
		return 0, err
	}
	if st.CurrentState != windows.SERVICE_RUNNING || st.ProcessId == 0 {
		return 0, errors.New("not running")
	}
	return st.ProcessId, nil
}
