# Exposure judge fixtures

- `expected-ports.toml`: the hand-kept list of what each lab container should answer on, read from `lab/compose.yml` by a person, never generated from Guard Dog code.
- `nmap-lab.gnmap`: a **hand-written, synthetic** nmap grepable file for the parser and comparator tests. It is not a recording of a real scan (its timestamps and service names are made up); the live reference comes from `lab/exposure/judge.sh` at test time.
