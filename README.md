# prism-testnet-auth-replay

Notes and a PoC for the authentication flow on `testnet.prism.market`
(`api.ApiAuth`, `api.ApiServicePublic`).

The web client logs in by signing a challenge: `GetChallenge(accountId)` returns
a number, the wallet signs `keccak256(str(number))`, and `VerifyChallenge` hands
back a JWT.

Two things make that replayable:

- `GetChallenge` returns the same value every time for a given account (it does
  not rotate), and `VerifyChallenge` never checks that the submitted `payload`
  matches an issued challenge. It only checks that `sig` is a valid signature of
  `keccak256(payload)` by the key that controls `accountId`.
- Comments are signed with the same primitive (`keccak256(content)`), and
  `GetComments` is public and returns `accountId`, `content` and `sig` for every
  comment.

So a comment signature taken from the public API can be sent to
`VerifyChallenge` as `(sig, payload=content, accountId)` and it mints a valid
session token for that account. No private key and no challenge are involved.

## run

```bash
python3 poc_auth_replay_takeover.py
```

It reads public comments, replays their signatures, and prints the minted
tokens' claims. One of the harvested accounts carries `roles:["ADMIN"]`.

`poc_auth_challenge.py` shows the static-challenge / no-tracking behaviour on
its own.
