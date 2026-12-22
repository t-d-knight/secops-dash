# Allowing a blocked USB storage device

For ICT staff handling a request to let a USB device work where Falcon Device Control blocks it.

**Only mass storage is restricted.** USB sticks, external drives, card readers and optical drives are blocked.
Every other device type (keyboards, mice, printers, cameras, audio, phones, most medical equipment) is allowed and
needs no exception. A device that combines storage with something else, such as a printer with a card slot, keeps
working; only its storage part is blocked. If the block event shows a class other than Mass storage, the policy
has changed: check with the Device Control owner before adding anything.

## Pick the route

| Request | Route | Example |
| --- | --- | --- |
| A device type the organisation relies on, from a known vendor, wherever it's plugged in | **A1. Allow the model and vendor** | Medical devices that show up as storage (to export readings or images), a known vendor's drives |
| One particular device the organisation has issued | **A2. Allow that device (with serial)** | A sanctioned drive, such as one issued for learning and development |
| A workstation that must take media from many different, unknown sources | **B. Tag the host `AllowUSB`** | A PC ingesting radiology images from third parties on USB or DVD |

We **don't** use user-based exceptions (allowing a person or AD group). Every request goes down route A or B.
Prefer A where it fits: it allows known devices and keeps the block for everything else on that PC.

## 1. Get the device details (route A)

1. Have the device plugged into a PC where it's blocked, so a block event exists.
2. In Falcon, go to **Endpoint security > Device control > Activity** (or **Device blocks**) and open the event.
   Note down:
   - the **device class** (Mass storage, Imaging and so on);
   - **Vendor ID** and **Product ID**. Device Manager also has them: under **Disk drives**, open the drive, then
     Properties > Details > **Parent**, e.g. `USB\VID_0781&PID_5581\4C530001234567` (VID, PID, then the serial).
     Ignore the drive's own Hardware Ids (`USBSTOR\Disk&Ven_…&Prod_…`): those are names, not IDs. Device Manager
     shows hex; Falcon wants decimal. In PowerShell, `[Convert]::ToInt32('0781',16)` gives `1921`;
   - the **serial**. If it contains `&` (e.g. `7&1a2b3c4&0`), Windows made it up because the device reports no
     serial: allow it by model (A1), not by serial;
   - the **Combined ID**.

   The event already shows these in the format the exception form wants.

## 2A. Add a device exception

1. **Where:** in each CID where the device is used, go to **Device control > Device policies > CID-wide exceptions**.
   An exception only applies in the CID it's made in.
2. **Class:** expand **Mass storage** and click **Add exception**. Don't use **Any class**: an Any class exception
   doesn't unblock a USB stick.
3. **Fill in** with **Manual entry** for A1, or **Combined ID** for A2:

   | Route | Vendor ID | Product ID | Serial | Covers |
   | --- | --- | --- | --- | --- |
   | A1, one model | decimal | decimal | blank | every unit of that model |
   | A1, whole vendor | decimal | blank | blank | everything that vendor makes, so only for a vendor you trust outright |
   | A2, one device | from the Combined ID | | | that unit only |
   | A2, an issued batch | decimal | decimal | pattern, e.g. `ABC123*`, with **Allow wildcards** ticked | the batch |

   Without *Allow wildcards* ticked, `*` is matched literally and matches nothing.
4. **Permissions:** Full access, or Read only if that's all that's needed.
5. **Description:** what the device is, who asked, and the ticket number. It's the only record of why the exception
   exists.
6. Click **Add exception**, then **Save**, then **Save** again.
7. Allow about 5 minutes for the change to reach PCs, then unplug the device and plug it back in.

## 2B. Tag the host

1. In Falcon host management, add the grouping tag **`AllowUSB`** to the workstation. Falcon stores it as
   `FalconGroupingTags/AllowUSB`.
2. The PC joins the AllowUSB dynamic group on its own, and that group's policy permits USB devices.
3. Allow about 5 minutes for the change to reach the PC, then reconnect the device.
4. To end the access, remove the tag.

**Keep it accountable:**
- Log every tagged PC, with the reason and the requester, in a ticket.
- Review the list now and then: search hosts by the tag.
- The tag allows every device on that PC, so use it only where route A can't work.

## If it still doesn't work

- **Too soon:** changes take up to about 5 minutes. Wait, then re-plug.
- **Wrong class:** the exception has to be under Mass storage, not Any class.
- **Wrong CID:** the exception has to be in the CID the PC is in.
- **Hex ID:** Vendor and Product IDs must be decimal.
- **Wildcard:** `*` only works with *Allow wildcards* ticked.
- **Still blocked:** open the newest block event to see which policy applied. A tagged PC that's still blocked
  usually means the AllowUSB policy sits below the enforcing policy in precedence, or the PC isn't in the group yet.
