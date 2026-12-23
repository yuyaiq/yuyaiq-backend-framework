package valkeybff

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"github.com/yuyaiq/yuyaiq-backend-framework/bff"
)

// NewExperimentalSessionCAS selects an incompatible persistence format for a
// new, independently accredited epoch. It never migrates, reads as legacy,
// falls back, or changes New's default. Initialize still requires absence.
func NewExperimentalSessionCAS(c Config) (*Store, error) {
	s, err := New(c)
	if err == nil {
		s.sessionCAS = true
	}
	return s, err
}

const hashRole = `if not string.find(redis.call('INFO', 'replication'), '\r\nrole:master\r\n', 1, true) then return 0 end
`
const hashNow = `local t = redis.call('TIME')
local us = tonumber(t[1]) * 1000000 + tonumber(t[2])
local clock = string.format('%.0f', us)
`
const readHash = "#!lua\n" + hashRole + hashNow + `
local kind = redis.call('TYPE', KEYS[1]).ok
if kind == 'none' then return {clock, {}} end
if kind ~= 'hash' then return 0 end
local budget = tonumber(redis.call('HGET', KEYS[1], 'bytes'))
if not budget or budget < 0 or budget > tonumber(ARGV[1]) then return 0 end
return {clock, redis.call('HGETALL', KEYS[1])}
`

// Realm-wide operations validate the snapshot revision, including every
// session-only mutation. Stage before swapping so even a staging error
// cannot leave the canonical realm missing or partly replaced.
const swapHash = "#!lua\n" + hashRole + hashNow + `
local kind = redis.call('TYPE', KEYS[1]).ok
if ARGV[1] == '' then
  if kind ~= 'none' then return 0 end
elseif kind ~= 'hash' or redis.call('HGET', KEYS[1], 'rev') ~= ARGV[1] then return 0 end
local untilAt = tonumber(ARGV[2])
if us < tonumber(ARGV[3]) or (untilAt ~= 0 and us >= untilAt) then return 0 end
if ARGV[4] == '' then return 1 end
if redis.call('EXISTS', KEYS[2]) ~= 0 then return 0 end
local function stage(...)
  local r = redis.pcall('HSET', KEYS[2], ...)
  if type(r) == 'table' and r.err then redis.call('DEL', KEYS[2]); return false end
  return true
end
if not stage('rev', ARGV[4], 'clock', clock, 'bytes', ARGV[5], 'body', ARGV[6], 'fed', ARGV[7]) then return 0 end
for i = 8, #ARGV, 128 do
  if not stage(unpack(ARGV, i, math.min(i + 127, #ARGV))) then return 0 end
end
local swap = redis.pcall('RENAME', KEYS[2], KEYS[1])
if type(swap) == 'table' and swap.err then redis.call('DEL', KEYS[2]); return 0 end
return 1
`

const readSessionHash = "#!lua\n" + hashRole + hashNow + `
if redis.call('TYPE', KEYS[1]).ok ~= 'hash' then return 0 end
local v = redis.call('HMGET', KEYS[1], ARGV[1], 'clock', 'fed', 'bytes', 'rev')
local budget = tonumber(v[4])
if not v[1] or not v[2] or v[3] ~= ARGV[2] or not v[5] or
   not budget or budget < 0 or budget > tonumber(ARGV[3]) or us < tonumber(v[2]) then return 0 end
return {clock, v[1]}
`

// Only the target row is compared, and it must still exist. A fresh row
// nonce also covers a delete/reinsert with the same logical ID and bytes.
const commitSessionHash = "#!lua\n" + hashRole + hashNow + `
if redis.call('TYPE', KEYS[1]).ok ~= 'hash' then return 0 end
local v = redis.call('HMGET', KEYS[1], ARGV[1], 'bytes', 'clock', 'fed', 'rev')
if not v[1] or v[1] ~= ARGV[2] or not v[3] or v[4] ~= ARGV[8] or not v[5] or
   us < tonumber(ARGV[5]) or us < tonumber(v[3]) or us >= tonumber(ARGV[6]) then return 0 end
local old = tonumber(v[2])
if not old or old < 0 or old > tonumber(ARGV[7]) then return 0 end
local budget = old + string.len(ARGV[3]) - string.len(v[1])
if budget < 0 or budget > tonumber(ARGV[7]) then return 0 end
redis.call('HSET', KEYS[1], ARGV[1], ARGV[3], 'rev', ARGV[4], 'clock', clock, 'bytes', budget)
return 1
`

func nonceHex() (string, error) {
	var n [16]byte
	_, err := rand.Read(n[:])
	return hex.EncodeToString(n[:]), err
}

func (s *Store) hashReply(result int64, err error, mutation bool, out *bff.ContinuityOutcome) error {
	if err != nil {
		if mutation {
			return bff.ErrWriteUncertain
		}
		return bff.ErrStore
	}
	if result != 1 {
		*out = bff.ContinuityNotCommitted
		return bff.ErrStore
	}
	if mutation {
		*out = bff.ContinuityCommitted
	}
	return nil
}

func (s *Store) transactHash(ctx context.Context, initialize bool, fn func(context.Context, *realm, time.Time) (time.Time, error), out *bff.ContinuityOutcome) error {
	reply, err := s.client.Do(ctx, s.client.B().Eval().Script(readHash).Numkeys(1).Key(s.key).Arg(strconv.Itoa(maxRealm)).Build()).ToArray()
	if err != nil || len(reply) != 2 {
		return bff.ErrStore
	}
	us, err := reply[0].AsInt64()
	if err != nil {
		return bff.ErrStore
	}
	now := time.UnixMicro(us).UTC()
	items, err := reply[1].ToArray()
	if err != nil || len(items)%2 != 0 || len(items) > 2*(10000+5) || initialize != (len(items) == 0) {
		return bff.ErrStore
	}
	r := s.empty()
	before := make(map[string]string, len(items)/2)
	for i := 0; i < len(items); i += 2 {
		k, ke := items[i].ToString()
		v, ve := items[i+1].ToString()
		if ke != nil || ve != nil {
			return bff.ErrStore
		}
		if _, duplicate := before[k]; duplicate {
			return bff.ErrStore
		}
		before[k] = v
	}
	if !initialize {
		fed := r.Federation
		if json.Unmarshal([]byte(before["body"]), r) != nil || r.Version != 1 || len(r.Sessions) != 0 ||
			r.Transactions == nil || r.Closed == nil || r.Events == nil || r.Federation != fed || before["fed"] != fed || len(before["rev"]) != 32 {
			return bff.ErrStore
		}
		clock, e := strconv.ParseInt(before["clock"], 10, 64)
		if e != nil || clock <= 0 || clock > us {
			return bff.ErrStore
		}
		r.LastMutation, r.Revision = time.UnixMicro(clock).UTC(), before["rev"]
		r.Sessions = make(map[string]row)
		for k, v := range before {
			if !strings.HasPrefix(k, "s:") {
				continue
			}
			var saved row
			if len(k) != 66 || len(v) <= 32 || json.Unmarshal([]byte(v[32:]), &saved) != nil {
				return bff.ErrStore
			}
			r.Sessions[k[2:]] = saved
		}
		if len(before) != len(r.Sessions)+5 {
			return bff.ErrStore
		}
	}
	prior, err := json.Marshal(r)
	if err != nil {
		return bff.ErrStore
	}
	if !initialize && before["bytes"] != strconv.Itoa(hashBudget(r, prior)) {
		return bff.ErrStore
	}
	until, err := fn(ctx, r, now)
	if err != nil || ctx.Err() != nil {
		return bff.ErrStore
	}
	if !initialize {
		data, e := json.Marshal(r)
		if e != nil {
			return bff.ErrStore
		}
		if string(data) == string(prior) {
			n, e := s.client.Do(ctx, s.client.B().Eval().Script(swapHash).Numkeys(2).
				Key(s.key, s.key+":noop").Arg(before["rev"], deadlineMicros(until), micro(now), "", "", "", "").Build()).AsInt64()
			return s.hashReply(n, e, false, out)
		}
	}
	rev, err := nonceHex()
	if err != nil {
		return bff.ErrStore
	}
	r.LastMutation, r.Revision = now, rev
	data, err := json.Marshal(r)
	if err != nil || hashBudget(r, data) > maxRealm {
		return bff.ErrStore
	}
	meta := *r
	meta.Sessions = nil
	body, err := json.Marshal(&meta)
	if err != nil {
		return bff.ErrStore
	}
	args := []string{before["rev"], deadlineMicros(until), micro(now), rev, strconv.Itoa(hashBudget(r, data)), string(body), r.Federation}
	for k, v := range r.Sessions {
		b, e := json.Marshal(v)
		if e != nil {
			return bff.ErrStore
		}
		field, raw := "s:"+k, rev+string(b)
		if prev := before[field]; len(prev) > 32 && prev[32:] == string(b) {
			raw = prev
		}
		args = append(args, field, raw)
	}
	*out = bff.ContinuityResultUncertain
	n, e := s.client.Do(ctx, s.client.B().Eval().Script(swapHash).Numkeys(2).
		Key(s.key, s.key+":stage:"+rev).Arg(args...).Build()).AsInt64()
	return s.hashReply(n, e, true, out)
}

// Canonical aggregate byte count plus the independent row nonces, reserved
// fixed headers and a maximum-width UTC timestamp. A narrow write changes
// exactly one canonical row's length; it never increases realm allocation
// by splitting the 8 MiB logical budget into independent per-row budgets.
func hashBudget(r *realm, data []byte) int {
	return len(data) + 32*len(r.Sessions) + 256 + 30 - len(r.LastMutation.UTC().Format(time.RFC3339Nano))
}

func deadlineMicros(t time.Time) string {
	if t.IsZero() {
		return "0"
	}
	return micro(t)
}

func (s *Store) maintainHash(ctx context.Context, id string, f func(context.Context, bff.Session) (bff.Session, error)) error {
	return s.withGuard(ctx, func(ctx context.Context, out *bff.ContinuityOutcome) error {
		field, fed, limit := "s:"+id, s.empty().Federation, strconv.Itoa(maxRealm)
		reply, e := s.client.Do(ctx, s.client.B().Eval().Script(readSessionHash).Numkeys(1).Key(s.key).
			Arg(field, fed, limit).Build()).ToArray()
		if e != nil || len(reply) != 2 {
			return bff.ErrStore
		}
		us, e := reply[0].AsInt64()
		raw, re := reply[1].ToString()
		now := time.UnixMicro(us).UTC()
		var old row
		if e != nil || re != nil || len(raw) <= 32 || len(raw) > maxRealm ||
			json.Unmarshal([]byte(raw[32:]), &old) != nil || !now.Before(old.expiry()) {
			return bff.ErrStore
		}
		next, e := s.maintainRow(ctx, id, old, f)
		if e != nil || ctx.Err() != nil {
			return bff.ErrStore
		}
		data, e := json.Marshal(next)
		if e != nil {
			return bff.ErrStore
		}
		rev, e := nonceHex()
		if e != nil {
			return bff.ErrStore
		}
		*out = bff.ContinuityResultUncertain
		n, e := s.client.Do(ctx, s.client.B().Eval().Script(commitSessionHash).Numkeys(1).Key(s.key).
			Arg(field, raw, rev+string(data), rev, micro(now), micro(old.expiry()), limit, fed).Build()).AsInt64()
		return s.hashReply(n, e, true, out)
	})
}
