# The Pi's demo relay

This strfry relay runs on the Pi and carries Guard Dog's private demo alerts
for a signet or regtest node. Anyone on the LAN can submit events to it. Use a
demo account and publish the relay port only on the Pi's LAN address.

From this directory, set `GD_RELAY_BIND` to the Pi's LAN address and start the relay.

```sh
export GD_RELAY_BIND='<pi-lan-ip>'
docker compose up -d
```

On the phone's demo account, put both `ws://strfry:7777` and
`ws://<pi-lan-ip>:7777` in the direct-message inbox relay list (kind 10050).
Publish that list to `ws://<pi-lan-ip>:7777`. The phone connects to the LAN
address, and Guard Dog checks the signed list for `ws://strfry:7777`.

The relay starts again after the Pi reboots. To stop it for good, run
`docker compose down` from this directory with `GD_RELAY_BIND` still set.
The named volume keeps the inbox list and other events across restarts. It
mounts at `/app/strfry-db`, the database folder owned by the upstream image's
relay user.
