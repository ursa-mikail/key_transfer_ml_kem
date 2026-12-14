# MK-STP Vault

Distribute static access keys to dedicated services through an ML-KEM (FIPS 203) key-transfer protocol.
React UI, Go API (stdlib `crypto/mlkem`, X25519 hybrid), Postgres.

## Use it (needs Docker only)

    ./up       start; prints the URL (http://localhost:8080) and the admin password
    ./down     stop, keep data
    ./clean    stop and erase everything (data, secrets, images)

Windows: run `up`, `down`, `clean` (the .cmd files). If `./up` is "permission denied": `chmod +x up down clean`.
Port busy? `PORT=9090 ./up`. Fixed password? `ADMIN_PASSWORD=yourpass ./up`.

## First 2 minutes

1. Open the URL, sign in with the printed password.
2. Click **One-click demo** on the Dashboard: it registers a service, adds a key, grants it and runs a live transfer.
3. Or go step by step: Services → Register, Static keys → Add, Services → Grant keys, Transfer lab → Run.

## How the protocol works

```mermaid
sequenceDiagram
    autonumber
    participant S as Service
    participant D as Distributor
    Note over S,D: Offline setup - service public key ek is pinned and token seed T is shared
    S->>D: M1 - ek, nonce r, timestamp, token MAC, X25519 public key
    Note over D: Checks pinned ek, token, clock, replay and hybrid flag
    Note over D: Encapsulates ss to ek, then HKDF derives K_enc and K_auth
    Note over D: Encrypts static keys with AES-256-GCM, bound to ct, r and identities
    D->>S: M2 - ct, X25519 public key, nonce, C, tag
    Note over D: Wipes ss and K_enc
    Note over S: Decapsulates with dk, derives keys, verifies tag, decrypts
    S->>D: M3 - confirmation MAC over ct, C and tag
    Note over D: Verifies confirmation and marks transfer delivered
```

Same flow in plain text:

```
  Service                                         Distributor
     |  M1: ek, r, ts, MAC token, X25519 pub          |
     |----------------------------------------------->|  verify pinned ek, token,
     |                                                |  clock, replay, hybrid flag
     |                                                |  ss = Encaps(ek); derive K_enc, K_auth
     |                                                |  C,tag = AES-GCM(K_enc, keys, AAD)
     |  M2: ct, X25519 pub, nonce, C, tag             |  wipe ss, K_enc
     |<-----------------------------------------------|
     |  ss = Decaps(dk, ct); derive; verify; decrypt  |
     |  M3: MAC(K_auth, ct || C || tag)               |
     |----------------------------------------------->|  verify -> delivered
```

## Notes

- Private keys of services made with "Generate here" live in this browser (localStorage). Use **Back up vault** on the Services page.
- A real service speaks the HTTP API described on the in-app **How it works** page; `frontend/src/proto.js` is a reference client.
- Postgres is not exposed. The web port binds to 127.0.0.1 only. The master key lives in a separate Docker volume from the database.
- Dev: `cd frontend && npm i && npm run dev` (proxies /api to :8081).
