package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

const schema = `
create table if not exists services(
 id text primary key, name text unique not null, kem text not null, hybrid boolean not null,
 ek bytea not null, ek_fp text not null, token_enc bytea not null, enabled boolean not null default true,
 created_at timestamptz not null default now(), last_transfer_at timestamptz);
create table if not exists static_keys(
 id text primary key, name text unique not null, description text not null default '', created_at timestamptz not null default now());
create table if not exists key_versions(
 key_id text not null references static_keys(id) on delete cascade, version int not null,
 value_enc bytea not null, fp text not null, created_at timestamptz not null default now(), primary key(key_id, version));
create table if not exists grants(
 service_id text not null references services(id) on delete cascade,
 key_id text not null references static_keys(id) on delete cascade, primary key(service_id, key_id));
create table if not exists transfers(
 id text primary key, service_id text not null, service_name text not null, status text not null,
 kem text not null, hybrid boolean not null, key_count int not null, expected_confirm bytea,
 created_at timestamptz not null default now(), confirmed_at timestamptz, detail text not null default '');
create table if not exists replay(service_id text not null, nonce bytea not null, seen_at timestamptz not null default now(), primary key(service_id, nonce));
create table if not exists audit(id bigserial primary key, at timestamptz not null default now(), actor text not null, action text not null, subject text not null, detail text not null default '');
`

type App struct {
	db      *pgxpool.Pool
	master  []byte
	sessKey []byte
	adminPW string
	idD     []byte
	rl      *limiter
}

type limiter struct {
	mu sync.Mutex
	m  map[string][]time.Time
}

func (l *limiter) allow(k string, n int, d time.Duration) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	var keep []time.Time
	for _, t := range l.m[k] {
		if now.Sub(t) < d {
			keep = append(keep, t)
		}
	}
	if len(keep) >= n {
		l.m[k] = keep
		return false
	}
	l.m[k] = append(keep, now)
	return true
}

func env(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

func loadFile(path string, gen func() string) string {
	if b, err := os.ReadFile(path); err == nil && strings.TrimSpace(string(b)) != "" {
		return strings.TrimSpace(string(b))
	}
	v := gen()
	_ = os.MkdirAll(filepath.Dir(path), 0o700)
	_ = os.WriteFile(path, []byte(v), 0o600)
	return v
}

func jw(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
func je(w http.ResponseWriter, code int, msg string) { jw(w, code, map[string]string{"error": msg}) }
func rd(w http.ResponseWriter, r *http.Request, v any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		je(w, 400, "invalid JSON body")
		return false
	}
	return true
}
func b64(b []byte) string            { return base64.StdEncoding.EncodeToString(b) }
func b64d(s string) ([]byte, error) { return base64.StdEncoding.DecodeString(s) }
func ip(r *http.Request) string {
	if v := r.Header.Get("X-Real-IP"); v != "" {
		return v
	}
	return r.RemoteAddr
}
func fp(b []byte, n int) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:])[:n] }

func qs[T any](ctx context.Context, db *pgxpool.Pool, sql string, args ...any) ([]T, error) {
	rows, err := db.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, pgx.RowToStructByName[T])
	if out == nil {
		out = []T{}
	}
	return out, err
}

func (a *App) audit(actor, action, subject, detail string) {
	_, _ = a.db.Exec(context.Background(), `insert into audit(actor,action,subject,detail) values($1,$2,$3,$4)`, actor, action, subject, detail)
}

// ---------- admin session ----------
func (a *App) mkToken() string {
	exp := strconv.FormatInt(time.Now().Add(12*time.Hour).Unix(), 10)
	return exp + "." + hex.EncodeToString(mac(a.sessKey, []byte(exp)))
}
func (a *App) validToken(t string) bool {
	p := strings.SplitN(t, ".", 2)
	if len(p) != 2 {
		return false
	}
	exp, err := strconv.ParseInt(p[0], 10, 64)
	if err != nil || time.Now().Unix() > exp {
		return false
	}
	return hmac.Equal([]byte(p[1]), []byte(hex.EncodeToString(mac(a.sessKey, []byte(p[0])))))
}
func (a *App) auth(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !a.validToken(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")) {
			je(w, 401, "session expired: sign in again")
			return
		}
		h(w, r)
	}
}

func (a *App) login(w http.ResponseWriter, r *http.Request) {
	if !a.rl.allow("login:"+ip(r), 8, time.Minute) {
		je(w, 429, "too many attempts: wait a minute")
		return
	}
	var in struct{ Password string }
	if !rd(w, r, &in) {
		return
	}
	x, y := sha256.Sum256([]byte(in.Password)), sha256.Sum256([]byte(a.adminPW))
	if subtle.ConstantTimeCompare(x[:], y[:]) != 1 {
		time.Sleep(400 * time.Millisecond)
		a.audit("admin", "login.failed", ip(r), "")
		je(w, 401, "wrong password")
		return
	}
	a.audit("admin", "login", ip(r), "")
	jw(w, 200, map[string]string{"token": a.mkToken()})
}

// ---------- models ----------
type Service struct {
	ID           string     `db:"id" json:"id"`
	Name         string     `db:"name" json:"name"`
	Kem          string     `db:"kem" json:"kem"`
	Hybrid       bool       `db:"hybrid" json:"hybrid"`
	Fp           string     `db:"ek_fp" json:"ek_fp"`
	Enabled      bool       `db:"enabled" json:"enabled"`
	CreatedAt    time.Time  `db:"created_at" json:"created_at"`
	LastTransfer *time.Time `db:"last_transfer_at" json:"last_transfer_at"`
	KeyIDs       []string   `db:"key_ids" json:"key_ids"`
}
type Key struct {
	ID          string    `db:"id" json:"id"`
	Name        string    `db:"name" json:"name"`
	Description string    `db:"description" json:"description"`
	Version     int       `db:"version" json:"version"`
	Fp          string    `db:"fp" json:"fp"`
	UpdatedAt   time.Time `db:"updated_at" json:"updated_at"`
	Grants      int       `db:"grants" json:"grants"`
}
type Transfer struct {
	ID          string     `db:"id" json:"id"`
	ServiceID   string     `db:"service_id" json:"service_id"`
	ServiceName string     `db:"service_name" json:"service_name"`
	Status      string     `db:"status" json:"status"`
	Kem         string     `db:"kem" json:"kem"`
	Hybrid      bool       `db:"hybrid" json:"hybrid"`
	KeyCount    int        `db:"key_count" json:"key_count"`
	CreatedAt   time.Time  `db:"created_at" json:"created_at"`
	ConfirmedAt *time.Time `db:"confirmed_at" json:"confirmed_at"`
	Detail      string     `db:"detail" json:"detail"`
}
type Audit struct {
	ID      int64     `db:"id" json:"id"`
	At      time.Time `db:"at" json:"at"`
	Actor   string    `db:"actor" json:"actor"`
	Action  string    `db:"action" json:"action"`
	Subject string    `db:"subject" json:"subject"`
	Detail  string    `db:"detail" json:"detail"`
}

const svcSQL = `select s.id,s.name,s.kem,s.hybrid,s.ek_fp,s.enabled,s.created_at,s.last_transfer_at,
 array(select key_id from grants g where g.service_id=s.id order by key_id) as key_ids from services s order by s.created_at`
const keySQL = `select k.id,k.name,k.description,v.version,v.fp,v.created_at as updated_at,
 (select count(*) from grants g where g.key_id=k.id)::int as grants
 from static_keys k join key_versions v on v.key_id=k.id and v.version=(select max(version) from key_versions where key_id=k.id) order by k.created_at`

func isUnique(err error) bool {
	var pe *pgconn.PgError
	return err != nil && errorsAs(err, &pe) && pe.Code == "23505"
}

// ---------- services ----------
func (a *App) listServices(w http.ResponseWriter, r *http.Request) {
	out, err := qs[Service](r.Context(), a.db, svcSQL)
	if err != nil {
		je(w, 500, err.Error())
		return
	}
	for i := range out {
		if out[i].KeyIDs == nil {
			out[i].KeyIDs = []string{}
		}
	}
	jw(w, 200, out)
}

func (a *App) createService(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name   string
		Kem    string
		Hybrid bool
		EK     string
	}
	if !rd(w, r, &in) {
		return
	}
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || len(in.Name) > 60 {
		je(w, 400, "service name must be 1-60 characters")
		return
	}
	ek, err := b64d(in.EK)
	if err != nil {
		je(w, 400, "encapsulation key must be base64")
		return
	}
	if _, _, err := kemEncaps(in.Kem, ek); err != nil {
		je(w, 400, "not a valid "+in.Kem+" encapsulation key (wrong size or failed FIPS 203 type check)")
		return
	}
	seed := rnd(32)
	enc, _ := sealBlob(a.master, seed)
	id := "svc_" + hex.EncodeToString(rnd(6))
	_, err = a.db.Exec(r.Context(), `insert into services(id,name,kem,hybrid,ek,ek_fp,token_enc) values($1,$2,$3,$4,$5,$6,$7)`,
		id, in.Name, in.Kem, in.Hybrid, ek, fp(ek, 16), enc)
	if isUnique(err) {
		je(w, 409, "a service named \""+in.Name+"\" already exists")
		return
	} else if err != nil {
		je(w, 500, err.Error())
		return
	}
	a.audit("admin", "service.register", in.Name, in.Kem+" hybrid="+strconv.FormatBool(in.Hybrid)+" ek="+fp(ek, 16))
	jw(w, 201, map[string]any{"id": id, "token_seed": b64(seed)})
}

func (a *App) patchService(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var in struct {
		Enabled *bool
		EK      *string
	}
	if !rd(w, r, &in) {
		return
	}
	if in.Enabled != nil {
		_, _ = a.db.Exec(r.Context(), `update services set enabled=$2 where id=$1`, id, *in.Enabled)
		a.audit("admin", "service.enabled", id, strconv.FormatBool(*in.Enabled))
	}
	if in.EK != nil {
		var kem string
		if err := a.db.QueryRow(r.Context(), `select kem from services where id=$1`, id).Scan(&kem); err != nil {
			je(w, 404, "service not found")
			return
		}
		ek, err := b64d(*in.EK)
		if err != nil {
			je(w, 400, "encapsulation key must be base64")
			return
		}
		if _, _, err := kemEncaps(kem, ek); err != nil {
			je(w, 400, "not a valid "+kem+" encapsulation key")
			return
		}
		_, _ = a.db.Exec(r.Context(), `update services set ek=$2, ek_fp=$3 where id=$1`, id, ek, fp(ek, 16))
		a.audit("admin", "service.rotate-ek", id, "new ek="+fp(ek, 16))
	}
	jw(w, 200, map[string]bool{"ok": true})
}

func (a *App) rotateToken(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	seed := rnd(32)
	enc, _ := sealBlob(a.master, seed)
	tag, err := a.db.Exec(r.Context(), `update services set token_enc=$2 where id=$1`, id, enc)
	if err != nil || tag.RowsAffected() == 0 {
		je(w, 404, "service not found")
		return
	}
	a.audit("admin", "service.rotate-token", id, "")
	jw(w, 200, map[string]string{"token_seed": b64(seed)})
}

func (a *App) setGrants(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var in struct {
		KeyIDs []string `json:"key_ids"`
	}
	if !rd(w, r, &in) {
		return
	}
	tx, err := a.db.Begin(r.Context())
	if err != nil {
		je(w, 500, err.Error())
		return
	}
	defer tx.Rollback(r.Context())
	if _, err = tx.Exec(r.Context(), `delete from grants where service_id=$1`, id); err == nil {
		for _, k := range in.KeyIDs {
			if _, err = tx.Exec(r.Context(), `insert into grants(service_id,key_id) values($1,$2)`, id, k); err != nil {
				break
			}
		}
	}
	if err == nil {
		err = tx.Commit(r.Context())
	}
	if err != nil {
		je(w, 400, "could not save grants: "+err.Error())
		return
	}
	a.audit("admin", "grants.set", id, strconv.Itoa(len(in.KeyIDs))+" key(s)")
	jw(w, 200, map[string]bool{"ok": true})
}

func (a *App) deleteService(w http.ResponseWriter, r *http.Request) {
	_, _ = a.db.Exec(r.Context(), `delete from services where id=$1`, r.PathValue("id"))
	a.audit("admin", "service.delete", r.PathValue("id"), "")
	jw(w, 200, map[string]bool{"ok": true})
}

// ---------- static keys ----------
func (a *App) listKeys(w http.ResponseWriter, r *http.Request) {
	out, err := qs[Key](r.Context(), a.db, keySQL)
	if err != nil {
		je(w, 500, err.Error())
		return
	}
	jw(w, 200, out)
}

func (a *App) createKey(w http.ResponseWriter, r *http.Request) {
	var in struct{ Name, Description, Value string }
	if !rd(w, r, &in) {
		return
	}
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || len(in.Name) > 80 || len(in.Value) > 8192 {
		je(w, 400, "key name must be 1-80 characters and value at most 8 KB")
		return
	}
	if in.Value == "" {
		in.Value = hex.EncodeToString(rnd(32))
	}
	enc, _ := sealBlob(a.master, []byte(in.Value))
	id := "key_" + hex.EncodeToString(rnd(6))
	tx, _ := a.db.Begin(r.Context())
	defer tx.Rollback(r.Context())
	_, err := tx.Exec(r.Context(), `insert into static_keys(id,name,description) values($1,$2,$3)`, id, in.Name, in.Description)
	if err == nil {
		_, err = tx.Exec(r.Context(), `insert into key_versions(key_id,version,value_enc,fp) values($1,1,$2,$3)`, id, enc, fp([]byte(in.Value), 12))
	}
	if isUnique(err) {
		je(w, 409, "a key named \""+in.Name+"\" already exists")
		return
	} else if err != nil {
		je(w, 500, err.Error())
		return
	}
	_ = tx.Commit(r.Context())
	a.audit("admin", "key.create", in.Name, "v1")
	jw(w, 201, map[string]string{"id": id})
}

func (a *App) rotateKey(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var in struct{ Value string }
	if !rd(w, r, &in) {
		return
	}
	if in.Value == "" {
		in.Value = hex.EncodeToString(rnd(32))
	}
	enc, _ := sealBlob(a.master, []byte(in.Value))
	var v int
	err := a.db.QueryRow(r.Context(), `insert into key_versions(key_id,version,value_enc,fp)
	 select $1::text, max(version)+1, $2::bytea, $3::text from key_versions where key_id=$1::text having count(*)>0 returning version`,
		id, enc, fp([]byte(in.Value), 12)).Scan(&v)
	if err != nil {
		je(w, 404, "key not found")
		return
	}
	a.audit("admin", "key.rotate", id, "v"+strconv.Itoa(v))
	jw(w, 200, map[string]int{"version": v})
}

func (a *App) deleteKey(w http.ResponseWriter, r *http.Request) {
	_, _ = a.db.Exec(r.Context(), `delete from static_keys where id=$1`, r.PathValue("id"))
	a.audit("admin", "key.delete", r.PathValue("id"), "")
	jw(w, 200, map[string]bool{"ok": true})
}

// ---------- activity ----------
func (a *App) listTransfers(w http.ResponseWriter, r *http.Request) {
	out, err := qs[Transfer](r.Context(), a.db, `select id,service_id,service_name,status,kem,hybrid,key_count,created_at,confirmed_at,detail from transfers order by created_at desc limit 100`)
	if err != nil {
		je(w, 500, err.Error())
		return
	}
	jw(w, 200, out)
}
func (a *App) listAudit(w http.ResponseWriter, r *http.Request) {
	out, err := qs[Audit](r.Context(), a.db, `select id,at,actor,action,subject,detail from audit order by id desc limit 150`)
	if err != nil {
		je(w, 500, err.Error())
		return
	}
	jw(w, 200, out)
}
func (a *App) overview(w http.ResponseWriter, r *http.Request) {
	var s, k, g, c, t, f int
	_ = a.db.QueryRow(r.Context(), `select (select count(*) from services),(select count(*) from static_keys),(select count(*) from grants),
	 (select count(*) from transfers where status='confirmed'),(select count(*) from transfers),
	 (select count(*) from transfers where status in ('failed','expired'))`).Scan(&s, &k, &g, &c, &t, &f)
	type day struct {
		Day string `json:"day"`
		N   int    `json:"n"`
	}
	series := []day{}
	rows, err := a.db.Query(r.Context(), `select to_char(d::date,'MM-DD'), count(t.id)::int from generate_series(current_date-13,current_date,'1 day') d
	 left join transfers t on t.created_at::date=d::date and t.status='confirmed' group by d order by d`)
	if err == nil {
		for rows.Next() {
			var x day
			_ = rows.Scan(&x.Day, &x.N)
			series = append(series, x)
		}
		rows.Close()
	}
	jw(w, 200, map[string]any{"services": s, "keys": k, "grants": g, "confirmed": c, "total": t, "failed": f, "series": series})
}

// ---------- MK-STP protocol (public, MAC-authenticated) ----------
func (a *App) info(w http.ResponseWriter, r *http.Request) {
	jw(w, 200, map[string]any{"version": proto, "distributor_id": string(a.idD), "kems": []string{"ML-KEM-768", "ML-KEM-1024"}, "max_clock_skew_s": 300, "confirm_window_s": 120})
}

func (a *App) protoInit(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if !a.rl.allow("init:"+ip(r), 40, time.Minute) {
		je(w, 429, "rate limited")
		return
	}
	var in struct {
		ServiceID string `json:"service_id"`
		EK        string `json:"ek"`
		R         string `json:"r"`
		TS        int64  `json:"ts"`
		Token     string `json:"token"`
		XPub      string `json:"x_pub"`
	}
	if !rd(w, r, &in) {
		return
	}
	// Every failure before authentication is one uniform answer; the reason goes to the audit log only.
	reject := func(why string) {
		a.audit("service:"+in.ServiceID, "transfer.rejected", in.ServiceID, why)
		je(w, 401, "transfer rejected")
	}
	var s struct {
		id, name, kem string
		hybrid, on    bool
		ek, tokenEnc  []byte
	}
	err := a.db.QueryRow(ctx, `select id,name,kem,hybrid,enabled,ek,token_enc from services where id=$1`, in.ServiceID).
		Scan(&s.id, &s.name, &s.kem, &s.hybrid, &s.on, &s.ek, &s.tokenEnc)
	if err != nil {
		reject("unknown service")
		return
	}
	if !s.on {
		reject("service disabled")
		return
	}
	rn, e1 := b64d(in.R)
	ek, e2 := b64d(in.EK)
	tok, e3 := b64d(in.Token)
	xpub, e4 := b64d(in.XPub)
	if e1 != nil || e2 != nil || e3 != nil || e4 != nil || len(rn) != 32 {
		reject("malformed M1")
		return
	}
	if !bytes.Equal(ek, s.ek) {
		reject("encapsulation key does not match pinned key")
		return
	}
	if d := time.Now().Unix() - in.TS; d > 300 || d < -300 {
		reject("timestamp outside 5 minute window")
		return
	}
	seed, err := openBlob(a.master, s.tokenEnc)
	if err != nil {
		reject("token seed unreadable")
		return
	}
	if !hmac.Equal(tok, tokenMAC(seed, a.idD, []byte(s.id), rn, strconv.FormatInt(in.TS, 10))) {
		reject("bad token")
		return
	}
	if s.hybrid != (len(xpub) > 0) || (s.hybrid && len(xpub) != 32) {
		reject("hybrid mode mismatch (downgrade attempt)")
		return
	}
	// Anti-replay: each nonce is accepted once.
	tag, err := a.db.Exec(ctx, `insert into replay(service_id,nonce) values($1,$2) on conflict do nothing`, s.id, rn)
	if err != nil || tag.RowsAffected() == 0 {
		a.audit("service:"+s.id, "transfer.replay-blocked", s.name, "nonce already seen")
		je(w, 409, "replay detected: nonce already used")
		return
	}
	// Authenticated from here on, so precise errors are fine.
	rows, err := a.db.Query(ctx, `select k.name, v.version, v.value_enc from grants g join static_keys k on k.id=g.key_id
	 join key_versions v on v.key_id=k.id and v.version=(select max(version) from key_versions where key_id=k.id)
	 where g.service_id=$1 order by k.name`, s.id)
	if err != nil {
		je(w, 500, "internal error")
		return
	}
	type item struct {
		Name    string `json:"name"`
		Version int    `json:"version"`
		Value   string `json:"value"`
	}
	items := []item{}
	for rows.Next() {
		var it item
		var enc []byte
		if rows.Scan(&it.Name, &it.Version, &enc) == nil {
			if pt, e := openBlob(a.master, enc); e == nil {
				it.Value = string(pt)
				items = append(items, it)
			}
		}
	}
	rows.Close()
	if len(items) == 0 {
		je(w, 409, "this service has no keys granted yet: grant at least one key in the console")
		return
	}
	ss, ct, err := kemEncaps(s.kem, s.ek)
	if err != nil {
		je(w, 500, "encapsulation failed")
		return
	}
	var xss, xs []byte
	if s.hybrid {
		if xss, xs, err = x25519Server(xpub); err != nil {
			je(w, 400, "invalid X25519 public key")
			return
		}
	}
	kenc, kauth, err := deriveKeys(s.kem, ss, xss, ct, xpub, xs, a.idD, []byte(s.id), rn)
	if err != nil {
		je(w, 500, "kdf failed")
		return
	}
	payload, _ := json.Marshal(map[string]any{"keys": items, "issued_at": time.Now().UTC().Format(time.RFC3339)})
	g, _ := gcm(kenc)
	nonce := rnd(g.NonceSize())
	sealed := g.Seal(nil, nonce, payload, lp(ct, rn, a.idD, []byte(s.id), xs))
	c, tg := sealed[:len(sealed)-16], sealed[len(sealed)-16:]
	tid := "trf_" + hex.EncodeToString(rnd(8))
	_, err = a.db.Exec(ctx, `insert into transfers(id,service_id,service_name,status,kem,hybrid,key_count,expected_confirm) values($1,$2,$3,'pending',$4,$5,$6,$7)`,
		tid, s.id, s.name, s.kem, s.hybrid, len(items), confirmMAC(kauth, ct, c, tg))
	// Erase ephemeral secrets as soon as M2 is built.
	for _, b := range [][]byte{ss, xss, kenc, kauth, payload, seed} {
		clear(b)
	}
	if err != nil {
		je(w, 500, "could not record transfer")
		return
	}
	a.audit("service:"+s.id, "transfer.issued", s.name, fmt.Sprintf("%s, %d key(s), hybrid=%v", s.kem, len(items), s.hybrid))
	jw(w, 200, map[string]any{"transfer_id": tid, "kem": s.kem, "ct": b64(ct), "x_pub": b64(xs), "nonce": b64(nonce), "c": b64(c), "tag": b64(tg), "confirm_window_s": 120})
}

func (a *App) protoConfirm(w http.ResponseWriter, r *http.Request) {
	if !a.rl.allow("confirm:"+ip(r), 60, time.Minute) {
		je(w, 429, "rate limited")
		return
	}
	var in struct {
		TransferID string `json:"transfer_id"`
		Confirm    string `json:"confirm"`
	}
	if !rd(w, r, &in) {
		return
	}
	var st, sid, name string
	var exp []byte
	var created time.Time
	err := a.db.QueryRow(r.Context(), `select status,expected_confirm,created_at,service_id,service_name from transfers where id=$1`, in.TransferID).Scan(&st, &exp, &created, &sid, &name)
	if err != nil || st != "pending" || time.Since(created) > 2*time.Minute {
		je(w, 400, "transfer is not awaiting confirmation")
		return
	}
	got, _ := b64d(in.Confirm)
	if !hmac.Equal(got, exp) {
		_, _ = a.db.Exec(r.Context(), `update transfers set status='failed', detail='wrong confirmation tag', expected_confirm=null where id=$1`, in.TransferID)
		a.audit("service:"+sid, "transfer.failed", name, "wrong confirmation tag")
		je(w, 401, "confirmation rejected")
		return
	}
	_, _ = a.db.Exec(r.Context(), `update transfers set status='confirmed', confirmed_at=now(), expected_confirm=null where id=$1`, in.TransferID)
	_, _ = a.db.Exec(r.Context(), `update services set last_transfer_at=now() where id=$1`, sid)
	a.audit("service:"+sid, "transfer.confirmed", name, "service proved decapsulation + decryption")
	jw(w, 200, map[string]bool{"ok": true})
}

func (a *App) sweeper() {
	for range time.Tick(20 * time.Second) {
		ctx := context.Background()
		_, _ = a.db.Exec(ctx, `update transfers set status='expired', detail='no confirmation within 2 minutes', expected_confirm=null where status='pending' and created_at < now()-interval '2 minutes'`)
		_, _ = a.db.Exec(ctx, `delete from replay where seen_at < now()-interval '15 minutes'`)
	}
}

func main() {
	ctx := context.Background()
	dir := env("DATA_DIR", "/data")
	_ = os.MkdirAll(dir, 0o700)
	a := &App{rl: &limiter{m: map[string][]time.Time{}}, idD: []byte(env("DISTRIBUTOR_ID", "mkstp-distributor"))}
	genHex := func(n int) func() string { return func() string { return hex.EncodeToString(rnd(n)) } }
	a.master, _ = hex.DecodeString(loadFile(dir+"/master.key", genHex(32)))
	a.sessKey, _ = hex.DecodeString(loadFile(dir+"/session.key", genHex(32)))
	if pw := os.Getenv("ADMIN_PASSWORD"); pw != "" {
		_ = os.WriteFile(dir+"/admin_password", []byte(pw), 0o600)
		a.adminPW = pw
	} else {
		a.adminPW = loadFile(dir+"/admin_password", genHex(10))
	}
	var err error
	for i := 0; i < 40; i++ {
		if a.db, err = pgxpool.New(ctx, os.Getenv("DATABASE_URL")); err == nil {
			if err = a.db.Ping(ctx); err == nil {
				break
			}
		}
		time.Sleep(time.Second)
	}
	if err != nil {
		log.Fatal("database unreachable: ", err)
	}
	if _, err = a.db.Exec(ctx, schema); err != nil {
		log.Fatal("schema: ", err)
	}
	go a.sweeper()

	m := http.NewServeMux()
	m.HandleFunc("GET /api/health", func(w http.ResponseWriter, r *http.Request) {
		if a.db.Ping(r.Context()) != nil {
			je(w, 503, "db down")
			return
		}
		jw(w, 200, map[string]bool{"ok": true})
	})
	m.HandleFunc("POST /api/login", a.login)
	m.HandleFunc("GET /api/protocol/info", a.info)
	m.HandleFunc("POST /api/protocol/init", a.protoInit)
	m.HandleFunc("POST /api/protocol/confirm", a.protoConfirm)
	m.HandleFunc("GET /api/overview", a.auth(a.overview))
	m.HandleFunc("GET /api/services", a.auth(a.listServices))
	m.HandleFunc("POST /api/services", a.auth(a.createService))
	m.HandleFunc("PATCH /api/services/{id}", a.auth(a.patchService))
	m.HandleFunc("DELETE /api/services/{id}", a.auth(a.deleteService))
	m.HandleFunc("POST /api/services/{id}/rotate-token", a.auth(a.rotateToken))
	m.HandleFunc("PUT /api/services/{id}/grants", a.auth(a.setGrants))
	m.HandleFunc("GET /api/keys", a.auth(a.listKeys))
	m.HandleFunc("POST /api/keys", a.auth(a.createKey))
	m.HandleFunc("POST /api/keys/{id}/rotate", a.auth(a.rotateKey))
	m.HandleFunc("DELETE /api/keys/{id}", a.auth(a.deleteKey))
	m.HandleFunc("GET /api/transfers", a.auth(a.listTransfers))
	m.HandleFunc("GET /api/audit", a.auth(a.listAudit))
	log.Println("MK-STP API listening on :8081")
	log.Fatal(http.ListenAndServe(":8081", m))
}
