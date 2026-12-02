# ESP-IDF partition tables

`identify` and `inspect headers` discover plaintext ESP-IDF partition tables in flash dumps, merged images, and standalone table binaries. No ESP-IDF installation or Python script is needed.

```bash
fat identify firmware.bin
fat inspect headers --file firmware.bin
fat inspect headers --file firmware.bin --json
fat inspect layout --file firmware.bin
```

## What the scan validates

The scan finds tables at arbitrary file offsets and checks:

- entry framing and alignment;
- ranges and non-overlap;
- unique labels;
- MD5 when present.

Legacy tables without MD5 are accepted. Reports retain numeric types, subtypes, and all flag bits, including unrecognized values. JSON includes rejected-candidate diagnostics. `inspect layout` locates the table bytes themselves.

## Offsets are flash addresses

Partition offsets are **flash addresses**. They are not automatically offsets in the input file: a cropped dump or standalone table may have a different origin. FAT does not infer the flash base, claim that referenced payloads are present, or decode NVS values.

Encrypted tables need decrypted input. Application-only images may contain no table.

The format follows [Espressif's partition-table documentation](https://docs.espressif.com/projects/esp-idf/en/stable/esp32/api-guides/partition-tables.html).