# SIG Mesh Lights for Home Assistant

Local control of Bluetooth SIG Mesh lights (tested with Tuya-based Maytoni "VM Track" lights)
through Home Assistant's Bluetooth stack, including ESPHome Bluetooth proxies. No Tuya gateway
and no cloud.

The lights must first be taken out of their old mesh (factory reset) and provisioned into
your own mesh network with the included `cli.py`. Lights that are reset leave the Tuya app.

## Install

1. HACS → ⋮ → Custom repositories → add this repository, type *Integration*.
2. Install **SIG Mesh Lights**, restart Home Assistant.

## Add lights

The CLI runs inside the Home Assistant container and talks directly to an ESPHome Bluetooth
proxy with active connections enabled. It creates the state file with your network keys on
first use (`/config/sigmesh/state.json`, mode 600; back it up, never publish it).

```sh
podman exec -e HA_TOKEN="$(cat ha_token)" homeassistant python /config/custom_components/sigmesh/cli.py scan
# reset a light (power off/on 3-5 times quickly), then within a few minutes:
podman exec -e HA_TOKEN="$(cat ha_token)" homeassistant python /config/custom_components/sigmesh/cli.py provision DC:23:4F:DD:21:E4 Corridor9
podman exec -e HA_TOKEN="$(cat ha_token)" homeassistant python /config/custom_components/sigmesh/cli.py configure DC:23:4F:DD:21:E4
```

Then add the integration (Settings → Devices & services → Add → SIG Mesh Lights) with the state
file path, or reload it if it already exists. Each configured light becomes a light entity
with on/off, brightness and colour temperature.

## Groups

```sh
podman exec -e HA_TOKEN=... homeassistant python /config/custom_components/sigmesh/cli.py group C001 CorridorLights all
```

subscribes the lights to a mesh group address. After a reload HA has a group light that switches all
members with one broadcast message (sent 3 times), then checks each member after 2 s and resends
directly to any that missed it.

## How it works

- The integration keeps one GATT connection to the mesh Proxy service (0x1828) of the
  provisioned light with the best signal, and reaches all other nodes through it (the mesh relays).
- Commands use the standard Generic OnOff, Light Lightness and Light CTL models.
- State is read when the connection comes up and every 5 minutes, and from command replies.

## Limits

- While the CLI uses an ESPHome proxy, that proxy stops feeding advertisements to HA. With HA_TOKEN set the
  CLI reloads the proxy's ESPHome entry at the end; otherwise reload it yourself.

- Only lights in range of a Bluetooth proxy, or relayed by a light of the same mesh, are reachable.
- A light holds one GATT connection; the CLI's `configure/get/onoff` can fail on the node the
  integration is connected through.
- IV Update and key refresh are not implemented (not needed for small home networks).
