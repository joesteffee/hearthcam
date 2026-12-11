# HAP compliance audit of a hearthcam accessory database

Compares the JSON we publish on `/accessories` against the HAP-NodeJS reference
implementation (which is what Apple's Home app validates against).

Run after pairing, then check offline:

```
# on Tower, needs /root/hapctl (hap-controller installed)
node accdump.js <device-id> <code> 10.5.7.7 51830 /tmp/acc.json
node checkacc.js /tmp/acc.json
```

## Reference tables (HAP-NodeJS master, fetched 2026-12-10)

`ServiceDefinitions.ts`:

| Service | UUID | Required characteristics |
|---|---|---|
| AccessoryInformation | `0000003E` | Identify `0014`, Manufacturer `0020`, Model `0021`, Name `0023`, SerialNumber `0030`, FirmwareRevision `0052` |
| CameraRTPStreamManagement | `00000110` | SelectedRTPStreamConfiguration `0117`, SetupEndpoints `0118`, StreamingStatus `0120`, SupportedAudioStreamConfiguration `0115`, SupportedRTPConfiguration `0116`, SupportedVideoStreamConfiguration `0114` (optional: `Active` `00B0`) |
| Microphone | `00000112` | Mute `011A` (optional: Volume `0119`) |
| ProtocolInformation | `000000A2` | Version `0037` |

Characteristic formats/perms (`CharacteristicDefinitions.ts`):

| Char | Format | Perms |
|---|---|---|
| Identify `0014` | bool | `[pw]` |
| SerialNumber `0030` | string, maxLen 64 | `[pr]` |
| FirmwareRevision `0052` | string | `[pr]` |
| Active `00B0` | uint8 0..1 step 1 | `[pr,pw,ev]` |
| Mute `011A` | bool | `[pr,pw,ev]` |
| Volume `0119` | uint8 0..100 percentage | `[pr,pw,ev]` |
| SupportedVideo/Audio/RTP `0114/0115/0116` | tlv8 | `[pr]` |
| SelectedRTPStreamConfiguration `0117` | tlv8 | `[pr,pw]` |
| SetupEndpoints `0118` | tlv8 | `[pr,pw]` |
| StreamingStatus `0120` | tlv8 | `[pr,ev]` |

## TLV8 reference values (HAP-NodeJS `RTPStreamManagement.ts`)

- `StreamingStatus` `0120`: TLV item type `01`, one byte: `00` AVAILABLE, `01`
  IN_USE, `02` UNAVAILABLE. Default on construct is AVAILABLE.
- `SelectedRTPStreamConfiguration` `0117` placeholder (`resetSelectedStreamConfiguration`):
  `tlv.encode(01, tlv.encode(02, 02))` = `01 02 02 01 01` → **SUSPEND_SESSION**, with
  NO session identifier.
- `SetupEndpoints` `0118` placeholder (`resetSetupEndpointsResponse`):
  `tlv.encode(02, 02)` = `02 01 02` → STATUS = ERROR.
- `SupportedVideoStreamConfiguration` `0114`: item type `01` wrapping one
  VideoCodecConfiguration per entry; inside it `01` CodecType, `02` CodecParameters
  (profile list `01`, level list `02`, PacketizationMode `03`), `03` Attributes list
  (ImageWidth `01` **uint16 LE**, ImageHeight `02` **uint16 LE**, FrameRate `03`),
  `04` RTP params.
- Lists use a `00 00` separator between entries of the same type.

## Result for hearthcam 2026-12-10 (bridge mode, 9 accessories)

`/accessories` structure is correct: 9 accessories, aid 1 = bridge root
(AccessoryInformation + ProtocolInformation), aid 2..9 = one camera accessory each
with AccessoryInformation + CameraRTPStreamManagement + Microphone, unique iids,
non-empty SerialNumber/FirmwareRevision.

Two TLV8 payload defects found and fixed:

1. **`0117` placeholder used the wrong tag for COMMAND.** `encode_selected_suspend()`
   emitted `01 03 02 01 02` (tag 3) instead of HAP-NodeJS's `01 02 02 01 01` (tag 2).
   Fixed in `src/hapcam.rs`.
2. **`0120` StreamingStatus was seeded IN_USE (1).** HAP-NodeJS seeds AVAILABLE (0)
   and only moves to IN_USE after the first setup request; an accessory that reports
   IN_USE before any session exists is inconsistent. Fixed in `src/hapcam.rs`.