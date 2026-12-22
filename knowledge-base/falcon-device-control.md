# Falcon Device Control: reference notes

Our own summary of CrowdStrike's Device Control documentation (Endpoint Security > Device Control, read
2026-12-23), plus what we found by testing. It is not a copy of the vendor doc. Check the current doc in the Falcon
console before relying on a detail for something important. For handling a request to allow a device, see the
one-pager: [usb-allow-requests.md](usb-allow-requests.md).

## The basics

- **What it controls:** USB devices on Windows and macOS. It also covers Bluetooth (macOS only), internal SD card
  readers, Thunderbolt mass storage (macOS) and Windows Storage Spaces.
- **Licence:** needs the Falcon Device Control subscription.
- **First switch-on:** Windows hosts need a reboot after Device Control is first enabled. Macs don't.
- **Roles:** Falcon Administrator and Device Control Manager can change policies. Security Lead, Investigator and
  Analyst can view device activity. A custom role needs the whole Device Control permission group.
- **When a change applies:** on Windows, a policy or exception applies the next time a device is connected, or at
  reboot. A device already plugged in isn't affected until then. On macOS it applies straight away.
- **Delay:** changes take about 5 minutes or less to reach an online host (tested 2026-12-23). Wait before testing,
  then unplug and re-plug. A test made straight after saving can look like a failure.

## Policies

- **Modes:**
  - **Monitor only:** logs what would have been blocked, blocks nothing.
  - **Monitor and enforce:** blocks.
  - **Off:** macOS only.
- **Default policy:** has the lowest precedence and can't be disabled. Out of the box it is Monitor only with full
  access. Keep it a safe catch-all.
- **Precedence:** a host gets the highest-precedence enabled policy among its host groups (1 beats 2). Disabling a
  policy drops its hosts to the next one.
- **Multi-CID (Flight Control):**
  - Policies made in the parent are inherited by every child CID, labelled *Global Admin*.
  - In a child, an inherited policy can only be assigned to host groups. To change it, duplicate it.
  - Policies made locally in a child always outrank inherited ones.
  - The parent can't view a child's device activity.
- **Device classes:** Audio/Video, Imaging, Mass storage, Mobile (MTP/PTP), Printer, Wireless (USB dongles, not
  Wi-Fi). **Any class** holds devices that fit none of those.
- **Permissions:**
  - Full access.
  - Full block.
  - Mass storage only: Read and write only, or Read only. With Read and write only, scripts and installers
    (`.bat`, `.msi`) still run, because the OS runs them, not Device Control.
- **Devices with several classes:**
  - Blocking any one class blocks the whole device.
  - The exception is Mass storage, which can be blocked on its own. A printer with a card slot keeps printing.
  - To control every part of such a device at once, use an Any class exception.

## Exceptions

**What an exception can match:** Vendor ID (VID), Product ID (PID), serial number (USB only) and class. Enter
VID and PID in **decimal**. Windows and our dashboards show them in hex: `0781` is `1921`.

**Precedence:** the most specific match wins, from most to least specific:
1. VID + PID + serial
2. VID + PID
3. VID + class
4. VID only
5. class only

**Which class to put it in:** the exception must go in the class the device falls in. That is the class shown in
the block event.
- *Tested 2026-12-23:* a VID + PID exception under **Any class** did not unblock a USB stick. The same exception
  under **Mass storage**, serial blank, did.

**How to enter it:**
- **Combined ID:** decimal VID, decimal PID and serial joined by underscores, as shown in the block event.
- **Manual entry:** type each field. The vendor and product *names* are labels only and don't affect matching.

**Wildcard serials:**
- Choose Manual entry and tick **Allow wildcards** (sensor 6.56 or later). Patterns use glob syntax: `*`, `?`, `[]`.
- Without the tick, `*` is matched literally and so matches nothing.
- There is a test box to try a sample serial against the pattern.

**Temporary exceptions:**
- Expire at a set time.
- Scheduled in local time in the console, but in UTC through the API.
- The End time column is hidden by default.

**CID-wide exceptions** (Device policies > CID-wide exceptions tab):
- USB only. They apply to every host in **the CID they're created in**, and no other. With several CIDs, add the
  exception in each.
- They override policy-specific exceptions.
- They follow the host's policy mode. If that policy is Off, the exception doesn't apply.

**Limits:**
- 15,000 exceptions per USB policy, which is a reason to use wildcards or VID + PID.
- Exceptions don't work for internal SD card readers, Thunderbolt storage or Storage Spaces.

**User-based exceptions** (Active Directory users or groups):
- Exist for Windows with sensor 7.40 or later, on-premises AD only.
- **We don't use them.** See the one-pager.

## Where the data is

**Falcon console:**
- **Device control > Activity:** every connection and block. Open an event for the device IDs, Combined ID, host
  and the policy that applied. An exception can be added from the event, but it goes into that policy, not
  CID-wide.
- **Device blocks:** devices stopped by Full block. Read-only and read/write-only restrictions aren't listed here.
- **Monitoring policy:** what a Monitor only policy would have blocked.
- **Device usage**, **Device usage by host**.
- **Files written to USB:** kept 30 days. Needs *Enhanced file metadata collection* turned on in the policy.
- These dashboards merge duplicate events, so their counts won't match an event search one for one.

**Event search / NG-SIEM:**
- `DcUsbDeviceBlocked` is an enforced block. `DcUsbDevicePolicyViolation` is a Monitor only "would block".
- One plug-in can raise several events, one per USB interface.
- Raw events are kept about 7 days.

**SecOps Dashboard:**
- The Endpoint Identity dashboard, "Removable media (Falcon)" row, has blocked-USB counts per day, top makes and
  the "Blocked USB devices" table. Its IDs are hex.
- It is filled nightly from the events above, so it isn't live.

**Fusion SOAR:** *Device control event* and *File written event* can start a workflow.

## Known limits worth knowing

- **VDI:** not recommended on VDI hosts (hosted desktops, published desktops). CrowdStrike reports compatibility
  problems, including blue screens. Keep such hosts in a Monitor only or permissive policy.
- **Other software:** DLP products and full-disk-encryption suites that hook USB can stop Device Control working
  properly. So can third-party USB stacks.
- **Redirected USB (RDP, RemoteFX):** the policy has to be on the server the session runs on, not the client.
- **Unformatted CDs and DVDs** that show up as mass storage can only be controlled by an Any class exception with
  their Combined ID.
- **Incompatible devices:** some devices (certain 4G modems, numpads, touchscreens, FTDI serial adapters) are
  known not to work. They show as *Device not supported* in Activity.
- **Custom notifications:** the default end-user message for a block is set in Support and resources > General
  settings > Notifications. Each policy can have its own.

## Troubleshooting checklist

1. The host rebooted after Device Control was first enabled (Windows).
2. The host is in a group that has the intended policy, and no higher-precedence policy overrides it.
3. The policy is enabled, and in the mode you expect.
4. The exception is in the right CID and the right class, with decimal IDs. Any wildcard has *Allow wildcards*
   ticked.
5. Nothing more specific matches first: a VID + PID + serial exception beats a VID + PID one.
6. Enough time has passed, and the device has been re-plugged. The latest block event names the policy that
   applied.
