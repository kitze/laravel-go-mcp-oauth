package mcpoauth

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"testing"
)

func TestW9TypedNilRPCError(t *testing.T) {
	var rpcErr *RPCError
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"direct", rpcErr},
		{"wrapped", fmt.Errorf("private handler details: %w", rpcErr)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			cfg := Config{ReadScope: "demo:read"}
			caller := &Caller{UserID: "1", Scopes: []string{cfg.ReadScope}}
			const origin = "https://api.example.test"
			const uri = "test://typed-nil"
			var srv Server

			t.Run("tool", func(t *testing.T) {
				srv.RegisterTool(Tool{
					Name:        "typed_nil",
					IsQuery:     true,
					InputSchema: map[string]any{"type": "object"},
				}, func(context.Context, Caller, json.RawMessage) (any, error) {
					return nil, tc.err
				})

				got, challenge := srv.handleToolCallPayload(ctx, cfg, origin, "/mcp", caller, 1,
					map[string]any{"name": "typed_nil", "arguments": map[string]any{}},
				)
				want := jsonRPCResultPayload(1, map[string]any{
					"isError": true,
					"content": []ToolContent{{Type: "text", Text: "Tool execution failed."}},
				})
				if challenge != "" || !reflect.DeepEqual(got, want) {
					t.Fatalf("got payload %#v, challenge %q; want %#v, no challenge", got, challenge, want)
				}
			})

			t.Run("resource", func(t *testing.T) {
				srv.RegisterResource(Resource{URI: uri, Name: "typed_nil"},
					func(context.Context, Caller, string) ([]ResourceContent, error) {
						return nil, tc.err
					},
				)

				got, challenge := srv.handleResourceReadPayload(ctx, cfg, origin, "/mcp", caller, 2,
					map[string]any{"uri": uri},
				)
				want := jsonRPCErrorPayload(2, ErrCodeInternal, "Resource read failed.", nil)
				if challenge != "" || !reflect.DeepEqual(got, want) {
					t.Fatalf("got payload %#v, challenge %q; want %#v, no challenge", got, challenge, want)
				}
			})
		})
	}
}
