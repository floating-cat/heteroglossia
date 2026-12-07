# ADR 0002: Protocol Implementation Limitations

## Context

This app does not implement all features of the protocols that it supports.
This ADR records which features it does not implement, and why.

## Decision

### SOCKS Inbound

- No SOCKS4: few clients use SOCKS4.
- No UDP: the SOCKS5 UDP design is poor and its performance is bad.

### Shadowsocks 2022 Carrier

This app supports Shadowsocks 2022 with these limitations:

- No UDP: this app does not implement UDP over TCP. UDP over QUIC with a
  different protocol is a better solution.
- Only the `2022-blake3-aes-128-gcm` method, not `2022-blake3-aes-256-gcm`:
  with one method, the user does not configure an encryption method, so the
  configuration is simpler. The difference between the two methods is not
  important in real use.
- No "Shadowsocks 2022 Extensible Identity Headers" specification: this app is
  for one user, and that specification is for many users.

### Trojan Carrier

- No UDP: the reason is the same as for the Shadowsocks carrier.

### NaiveProxy Carrier

- No HTTP/3: not implemented yet. A future version can implement it.

### SunnyQUIC Carrier

- No UDP: not implemented yet. A future version can implement it.

## Consequences

- UDP traffic cannot go through this app.
- Update this ADR when a limitation is added or removed.
