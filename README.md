# sdtp - Stateless Data Transport Protocol

A simple TCP-like protocol built over UDP.

- Ping-pong packets for peers online checks.
- Multicast peer announcements.
- 2-step tunnel (stream) initialization with optional custom payloads on each
  step. Can be used to provide key exchange material for shared secret
  generation.
- Read/write ahead mechanism (peers can send multiple stream segments at once
  and process them in parallel without waiting for each to be accepted
  sequentially).

Author: [Nikita Podvirnyi](https://github.com/krypt0nn) \
Licensed under [GPL-3.0-or-later](./LICENSE)
