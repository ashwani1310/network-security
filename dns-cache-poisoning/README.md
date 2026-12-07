# DNS Cache Poisoning Lab

A lab exercise showing how forged DNS responses can poison a resolver's cache. It extends the starter program from the Remote DNS Cache Poisoning Attack Lab and was written for an isolated set of virtual machines.

`udp.c` is the lab program. Its addresses refer to the private lab network (`192.168.15.0/24`).

Run this only in an isolated lab that you control.

## Defenses

- **DNSSEC validation** lets the resolver reject records that are not correctly signed.
- **Source port randomization** makes a matching forged response much harder to guess.
- **Restricting recursion** to trusted clients limits who can trigger lookups.
