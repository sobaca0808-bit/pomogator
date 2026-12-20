//go:build !windows

package tun

import "context"

func newInboundStack(ctx context.Context,o StackOptions,h ConnectionHandler,_ string)(Stack,error) {
    return NewStack(ctx,o,h)
}
