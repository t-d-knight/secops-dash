# Allowing a blocked USB device: one-pager

For ICT staff handling a request to let a USB device work where Falcon Device Control blocks it. Background and
detail are in [falcon-device-control.md](falcon-device-control.md).

## Pick the route

| Request | Route | Scope |
| --- | --- | --- |
| A specific device type the organisation relies on (medical equipment, a scanner, a label printer) | **A. Allow the device (VID + PID)** | Every PC in every CID |
| One particular device, such as a single approved drive | **A, narrowed with the serial** | That device only |
| A workstation that genuinely needs many different devices ad hoc (clinical engineering, imaging, a support bench) | **B. Bypass the host (tag)** | That PC only, any device |

We **don't** use user-based exceptions (allowing a person or AD group). Every request goes down route A or B.
Prefer A where it fits: it allows one known device and keeps the block for everything else.

## 1. Get the device details

1. Have the device plugged into the PC where it's blocked, so a block event exists.
2. In Falcon, go to **Endpoint security > Device control > Activity** (or **Device blocks**) and open the event.
   Note down:
   - the **device class** (Mass storage, Imaging and so on);
   - **Vendor ID** and **Product ID**;
   - the **serial**;
   - the **Combined ID**.

   The event already shows these in the format the exception form wants.
3. You can also use the SecOps Dashboard: Endpoint Identity > "Blocked USB devices". It updates overnight, and its
   IDs are **hex**. Falcon wants **decimal**: `0781` becomes `1921`. In PowerShell:
   `[Convert]::ToInt32('0781',16)`.

## 2A. Allow the device (VID + PID)

1. **Where:** in each CID where the device is used, go to **Device control > Device policies > CID-wide exceptions**.
   An exception only applies in the CID it's made in.
2. **Class:** expand the **same class as the block event**, usually **Mass storage**, and click **Add exception**.
   Don't use **Any class** unless the event says Any class. An Any class exception doesn't unblock a USB stick.
3. **Fill in:**
   - **Manual entry:** Vendor ID and Product ID in decimal, serial **blank**. That covers every unit of that model.
   - **For one device only:** use **Combined ID** and paste it from the event.
   - **For a block of serials:** Manual entry, tick **Allow wildcards**, then a pattern such as `ABC123*`.
4. **Permissions:** Full access, or Read only if that's all that's needed.
5. **Description:** what the device is, who asked, and the ticket number. It's the only record of why the exception
   exists.
6. Click **Add exception**, then **Save**, then **Save** again.
7. Wait a while for the change to reach PCs, then unplug the device and plug it back in.

## 2B. Bypass the host (tag)

**Day to day:** add the grouping tag **`DeviceControl-Bypass`** to the workstation in Falcon host management. The
PC joins the bypass group by itself, and the bypass policy applies at the next device connection. To remove the
bypass, remove the tag.

**One-time setup, per CID**, done by a Device Control Manager:
1. **Group:** a dynamic host group whose rule is "carries the tag `DeviceControl-Bypass`".
2. **Policy:** a Device Control policy, preferably a copy of the enforcing policy set to **Monitor only**.
   - The PC can then use any device.
   - Every use is still logged as a policy violation, so it shows on the dashboard's "Policy violations (monitor
     only)" panel.
   - The alternative is an enforcing policy with Mass storage on Full access. It allows the same, but leaves no
     record.
3. **Assignment:** assign that policy to the group, with **higher precedence than the enforcing policy**.
4. **Tags tooling:** secops-dash's tag sync never adds or removes this tag, because it is outside the prefixes the
   sync manages. The group sync can create the dynamic group if `DeviceControl-` is added to its `tag_prefixes`.
   Assigning the policy is always done by hand.

**Keep it accountable:**
- Log every tagged PC, with the reason, in a ticket.
- Review the list now and then: search hosts by the tag.
- A bypass covers every device on that PC, so use it only where route A can't work.

## If it still doesn't work

- **Too soon:** wait longer, then re-plug.
- **Wrong class:** the exception has to be in the class the event shows.
- **Wrong CID:** the exception has to be in the CID the PC is in.
- **Hex ID:** Vendor and Product IDs must be decimal.
- **Wildcard:** `*` only works with *Allow wildcards* ticked.
- **Still blocked:** open the newest block event to see which policy applied. A PC that is still blocked after
  tagging usually means the bypass policy's precedence is below the enforcing one.
