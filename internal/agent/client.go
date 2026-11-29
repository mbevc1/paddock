package agent

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"sync"

	"golang.org/x/sys/unix"

	"github.com/mbevc1/paddock/internal/api"
)

// Client sends requests over one agent connection. It is safe for concurrent use; requests
// are serialized on the connection.
type Client struct {
	mu     sync.Mutex
	conn   net.Conn
	reader *bufio.Reader
	seq    int
}

// Dial connects to the agent socket.
func Dial(ctx context.Context, path string) (*Client, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", path)
	if err != nil {
		return nil, fmt.Errorf("connect to agent: %w", err)
	}
	return NewClient(conn), nil
}

// NewClient wraps an established connection to the agent.
func NewClient(conn net.Conn) *Client {
	return &Client{conn: conn, reader: bufio.NewReaderSize(conn, 64*1024)}
}

// Close closes the connection.
func (c *Client) Close() error { return c.conn.Close() }

// Call runs op and decodes its result into result, which may be nil. Agent errors come back
// as *api.Error.
func (c *Client) Call(ctx context.Context, op string, actor *api.Actor, adminTOTP string, args, result any) error {
	_, err := c.call(ctx, op, actor, adminTOTP, args, result, false)
	return err
}

// CallFile runs an op that answers with an open file, such as db.dumps.open, and decodes its
// result like Call. The caller closes the file.
func (c *Client) CallFile(ctx context.Context, op string, actor *api.Actor, adminTOTP string, args, result any) (*os.File, error) {
	return c.call(ctx, op, actor, adminTOTP, args, result, true)
}

func (c *Client) call(ctx context.Context, op string, actor *api.Actor, adminTOTP string, args, result any, wantFile bool) (*os.File, error) {
	var raw json.RawMessage
	if args != nil {
		b, err := json.Marshal(args)
		if err != nil {
			return nil, err
		}
		raw = b
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.seq++
	req := api.Request{ID: "c" + strconv.Itoa(c.seq), Op: op, Actor: actor, AdminTOTP: adminTOTP, Args: raw}
	line, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	if deadline, ok := ctx.Deadline(); ok {
		if err := c.conn.SetDeadline(deadline); err != nil {
			return nil, err
		}
	}
	stop := context.AfterFunc(ctx, func() { _ = c.conn.Close() })
	defer stop()
	if _, err := c.conn.Write(append(line, '\n')); err != nil {
		return nil, fmt.Errorf("send to agent: %w", err)
	}
	var respLine []byte
	var file *os.File
	if wantFile {
		respLine, file, err = c.readWithFile()
	} else {
		respLine, err = c.reader.ReadBytes('\n')
	}
	if err != nil {
		return nil, fmt.Errorf("read from agent: %w", err)
	}
	fail := func(err error) (*os.File, error) {
		if file != nil {
			_ = file.Close()
		}
		return nil, err
	}
	var resp api.Response
	if err := json.Unmarshal(respLine, &resp); err != nil {
		return fail(fmt.Errorf("decode agent response: %w", err))
	}
	if resp.ID != req.ID && resp.Error == nil {
		return fail(fmt.Errorf("agent answered request %q, want %q", resp.ID, req.ID))
	}
	if !resp.OK {
		if resp.Error == nil {
			return fail(api.Errorf(api.CodeInternal, "agent returned no error detail"))
		}
		return fail(resp.Error)
	}
	if wantFile && (file == nil || !resp.FD) {
		return fail(fmt.Errorf("agent sent no file for %s", op))
	}
	if result != nil && len(resp.Result) > 0 {
		if err := json.Unmarshal(resp.Result, result); err != nil {
			return fail(err)
		}
	}
	return file, nil
}

// readWithFile reads one response line with recvmsg, which also receives a descriptor sent
// with it; a plain read would drop the descriptor.
func (c *Client) readWithFile() ([]byte, *os.File, error) {
	uc, ok := c.conn.(*net.UnixConn)
	if !ok {
		return nil, nil, errors.New("the agent connection cannot carry files")
	}
	if c.reader.Buffered() > 0 {
		return nil, nil, errors.New("unread data before the response")
	}
	var line []byte
	var files []*os.File
	closeAll := func() {
		for _, f := range files {
			_ = f.Close()
		}
	}
	buf := make([]byte, 64*1024)
	oob := make([]byte, unix.CmsgSpace(4))
	for {
		n, oobn, flags, _, err := uc.ReadMsgUnix(buf, oob)
		if oobn > 0 {
			got, perr := parseRights(oob[:oobn])
			files = append(files, got...)
			if perr != nil {
				closeAll()
				return nil, nil, perr
			}
		}
		if flags&unix.MSG_CTRUNC != 0 {
			closeAll()
			return nil, nil, errors.New("the agent sent more than one file")
		}
		line = append(line, buf[:n]...)
		if err != nil {
			closeAll()
			return nil, nil, err
		}
		if i := bytes.IndexByte(line, '\n'); i >= 0 {
			if i != len(line)-1 {
				closeAll()
				return nil, nil, errors.New("data after the response")
			}
			break
		}
	}
	switch len(files) {
	case 0:
		return line, nil, nil
	case 1:
		return line, files[0], nil
	}
	closeAll()
	return nil, nil, errors.New("the agent sent more than one file")
}

func parseRights(oob []byte) ([]*os.File, error) {
	msgs, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return nil, err
	}
	var files []*os.File
	for i := range msgs {
		fds, err := unix.ParseUnixRights(&msgs[i])
		if err != nil {
			return files, err
		}
		for _, fd := range fds {
			files = append(files, os.NewFile(uintptr(fd), "agent file"))
		}
	}
	return files, nil
}
