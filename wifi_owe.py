"""Native Wi-Fi API. 저장하지 않는 임시 프로필로 지정 BSSID에 연결한다."""
import argparse
import ctypes as c
import struct
import uuid
from xml.sax.saxutils import escape


def connect(guid, ssid, bssid, security):
    class Parameters(c.Structure):
        _fields_ = [("mode", c.c_uint32), ("profile", c.c_wchar_p), ("ssid", c.c_void_p),
                    ("bssids", c.c_void_p), ("bss_type", c.c_uint32), ("flags", c.c_uint32)]

    mac = bytes.fromhex(bssid.replace(":", ""))
    if len(mac) != 6 or not 1 <= len(ssid.encode()) <= 32:
        raise ValueError("SSID 또는 BSSID 형식 오류")
    auth, cipher = {"owe": ("OWE", "AES"), "open": ("open", "none")}[security]
    profile = (f'<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">'
               f'<name>{escape(ssid)}</name><SSIDConfig><SSID><hex>{ssid.encode().hex()}</hex>'
               '</SSID></SSIDConfig><connectionType>ESS</connectionType><connectionMode>manual</connectionMode>'
               f'<MSM><security><authEncryption><authentication>{auth}</authentication><encryption>{cipher}</encryption>'
               '<useOneX>false</useOneX></authEncryption></security></MSM></WLANProfile>')
    api = c.WinDLL("wlanapi")
    handle, version = c.c_void_p(), c.c_uint32()
    err = api.WlanOpenHandle(2, None, c.byref(version), c.byref(handle))
    if err:
        raise c.WinError(err)
    try:
        # DOT11_BSSID_LIST, revision 1, one address, DWORD alignment.
        targets = c.create_string_buffer(struct.pack("<BBHII6s2x", 0x80, 1, 20, 1, 1, mac))
        params = Parameters(1, profile, None, c.addressof(targets), 1, 0)
        iface = c.create_string_buffer(uuid.UUID(guid).bytes_le)
        err = api.WlanConnect(handle, iface, c.byref(params), None)
        if err:
            raise c.WinError(err)
    finally:
        api.WlanCloseHandle(handle, None)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    for arg in ("guid", "ssid", "bssid"):
        parser.add_argument(arg)
    parser.add_argument("--security", choices=("owe", "open"), default="owe")
    args = parser.parse_args()
    connect(args.guid, args.ssid, args.bssid, args.security)
