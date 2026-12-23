package bff

import (
	"strconv"
	"testing"
)

func TestPinnedUpstreamResultPolicies(t *testing.T) {
	for _, c := range []struct{ status, legacy, exact int }{
		{200, 204, 204}, {201, 204, 502}, {202, 204, 502}, {204, 204, 502},
		{206, 204, 502}, {299, 204, 502}, {302, 502, 502}, {400, 502, 502},
		{401, 401, 401}, {403, 403, 403}, {404, 502, 502}, {500, 502, 502},
		{502, 502, 502}, {503, 502, 503}, {504, 502, 502},
	} {
		t.Run(strconv.Itoa(c.status), func(t *testing.T) {
			if projectUpstreamStatus(DefaultUpstreamResult, c.status) != c.legacy {
				t.Fatal("default status projection changed")
			}
			if projectUpstreamStatus(ExactResourceReadResult, c.status) != c.exact {
				t.Fatal("governed read status did not match contract")
			}
		})
	}
}
