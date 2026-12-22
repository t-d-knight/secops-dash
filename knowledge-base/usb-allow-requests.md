# Allowing a blocked USB storage device

How a request to let a blocked USB storage device work is approved and actioned.

- **Who:** Cyber Security does every step, and all changes are made in CrowdStrike Falcon.
- **Approval:**
  - **Routine requests** need sign-off from both approvers in the current approval path, recorded in the ticket,
    before any change is made.
  - **Clinically or business-urgent requests:** Cyber Security has standing approval to make the call and act
    straight away. Examples: legal needs files from a drive now; temperature sensor data can't otherwise be loaded.
    Record the reason in the ticket.
- **Status:** interim process. Review periods are still to be set.

**Only mass storage is restricted.** USB sticks, external drives, card readers and optical drives are blocked.
Every other device type (keyboards, mice, printers, cameras, audio, phones, most medical equipment) is allowed and
needs no exception. A device that combines storage with something else, such as a printer with a card slot, keeps
working; only its storage part is blocked. If the block event shows a class other than Mass storage, the policy
has changed: stop and check within Cyber Security before adding anything.

## Pick the route

Choose the **lowest-risk route that meets the need**. Risk is how much unknown storage the change lets in.

| Risk | Route | What it allows | Use for |
| --- | --- | --- | --- |
| **Low** | **A2. One device** (serial) | That single unit, on any PC | An organisation-issued drive, such as one for learning and development |
| **Low** | **A2. Issued batch** (serial pattern) | Units whose serials match the pattern | A batch of drives the organisation bought and issued |
| **Medium** | **A1. One model** (Vendor ID + Product ID) | Every unit of that model, on any PC, including one bought privately | Medical devices that show up as storage (to export readings or images), other specialist equipment |
| **High** | **A1. Whole vendor** (Vendor ID only) | Everything that vendor makes, on any PC | Only a specialist vendor that makes no general-purpose storage |
| **Highest** | **B1. Tag the host `AllowUSB`: approved standing use** | Any storage device, from any source, on that PC | A dedicated machine whose job needs it: a media ingest workstation (third-party images on USB or DVD), a technician laptop that delivers firmware |
| **Highest** | **B2. Tag the host `AllowUSB`: emergency** | As B1, for a short time | An urgent clinical or business need that can't wait for route A |

- **A1 for a common model:** treat it as **High**. Allowing a popular consumer stick or drive model by Vendor ID +
  Product ID opens it to anyone who owns one.
- **Route B turns off the storage block for that PC entirely.** Use it only for a named machine whose job
  genuinely needs it (B1, through the approval path), or in an emergency (B2, as short as possible). It's never for
  general-use desks or for convenience.
- **Not used:** user-based exceptions (allowing a person or AD group). Every request goes down route A or B.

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

## 2B. Tag the host (B1 standing use, B2 emergency)

1. In Falcon host management, add the grouping tag **`AllowUSB`** to the workstation. Falcon stores it as
   `FalconGroupingTags/AllowUSB`.
2. The PC joins the AllowUSB dynamic group on its own, and that group's policy permits USB devices.
3. Allow about 5 minutes for the change to reach the PC, then reconnect the device.
4. **Remove the tag:**
   - **B1:** when the machine's role changes, or at review if it's no longer needed.
   - **B2:** when the emergency is over, or by the removal date in the ticket, whichever comes first.

**Keep it accountable:**
- **Record in the ticket:**
  - the PC;
  - the reason (for B1, the machine's role; for B2, why it couldn't wait);
  - the requester;
  - who approved, or that it was an urgent call by Cyber Security;
  - for B1, a **review date**; for B2, a **removal date**.

  Standard periods are to be confirmed. Until then, set the shortest period that covers the need.
- **B2:** keep the ticket open until the tag is removed. If the need turns out to be ongoing, either move it to a
  route A exception or put it through approval as B1.
- **Leftover tags:** search hosts for the tag regularly. Any PC still tagged without an approved B1 record or an
  open B2 ticket gets the tag removed.

## If it still doesn't work

- **Too soon:** changes take up to about 5 minutes. Wait, then re-plug.
- **Wrong class:** the exception has to be under Mass storage, not Any class.
- **Wrong CID:** the exception has to be in the CID the PC is in.
- **Hex ID:** Vendor and Product IDs must be decimal.
- **Wildcard:** `*` only works with *Allow wildcards* ticked.
- **Still blocked:** open the newest block event to see which policy applied. A tagged PC that's still blocked
  usually means the AllowUSB policy sits below the enforcing policy in precedence, or the PC isn't in the group yet.
