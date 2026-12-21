// USB devices Device Control stopped -- the falcon_usb collector's second
// NG-SIEM query, one row per event:
//   DcUsbDeviceBlocked          the policy blocked the device (enforced)
//   DcUsbDevicePolicyViolation  the device broke policy; in monitor-only mode
//                               this is the "would have been blocked" event
// One plug-in can raise several events (one per USB interface), so the
// collector counts attempts as distinct minutes per PC and device.
// Serial, vendor and product IDs come from DeviceInstanceId
// (USB\VID_xxxx&PID_yyyy\<serial>), as the file-writes query does.
// UserName is kept when the event carries it; not every sensor version does.
// Paste it into Advanced Event Search to check it.
#repo=base_sensor
| in(#event_simpleName, values=[DcUsbDeviceBlocked, DcUsbDevicePolicyViolation])
| EventName := #event_simpleName
| table([@timestamp, EventName, aid, ComputerName, UserName, DeviceInstanceId, DeviceManufacturer, DeviceProduct,
         DeviceSerialNumber, event_platform], sortby=@timestamp, order=desc, limit=max)
