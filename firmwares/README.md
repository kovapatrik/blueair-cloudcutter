# Firmware files

Put ESPHome (or other ESP32 app) firmware here and pass **only the filename**:

```bash
cp ~/Downloads/esphome.bin firmwares/
./blueair-cloudcutter.sh exploit --iface wld0 --firmware esphome.bin ...
```

The folder is mounted read-only at `/firmwares` inside the container. `*.bin`
files are gitignored, so firmware is never committed by accident. YAML files are
tracked, so an example configuration can live here too.

Use the ESPHome **OTA update** binary, not the "Factory format" image.

## ESPHome example

[`esphome-example.yaml`](esphome-example.yaml) is a full replacement firmware
configuration: fan, lamps, PM2.5, ionizer, touch pads, filter accounting, the
stock standby/manual/auto/night state machine, latched fan faults, and a Home
Assistant Mode select plus services. It needs ESPHome 2026.11 or newer.

Create `firmwares/secrets.yaml` next to the example before building:

```yaml
ota_password: "choose-a-password"
wifi_ssid: "your-ssid"
wifi_password: "your-password"
```

Then:

```bash
esphome config firmwares/esphome-example.yaml
esphome compile firmwares/esphome-example.yaml
```

The example targets the BlueAir nb_l (motor/filter type 1). Review the Status
section at the end of the file before flashing: the new mode and safety logic
is not hardware-confirmed.
