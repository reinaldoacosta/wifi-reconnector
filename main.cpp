// wifi-reconnector: tray tool that keeps a Windows Wi-Fi adapter connected
// to the user's saved networks, in a user-defined priority order.

#define WINVER 0x0601
#define _WIN32_WINNT 0x0601
#define _WIN32_IE 0x0600

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <windowsx.h>
#include <commctrl.h>
#include <shellapi.h>
#include <objbase.h>
#include <shlobj.h>
#include <wininet.h>
#include <wchar.h>

#include <algorithm>
#include <map>
#include <string>
#include <vector>

#include <wlanapi.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <netlistmgr.h>
#include <gdiplus.h>

#include "resource.h"

#ifndef WLAN_CONNECTION_HIDDEN_NETWORK
#define WLAN_CONNECTION_HIDDEN_NETWORK 0x00000001
#endif
#ifndef WLAN_PROFILE_USER
#define WLAN_PROFILE_USER 0x00000002
#endif

// Layout of WLAN_CONNECTION_PARAMETERS; declared locally because header
// field names differ between SDK versions (dwOptions vs dwFlags).
struct WlanConnectParams {
    WLAN_CONNECTION_MODE wlanConnectionMode;
    LPCWSTR              strProfile;
    PDOT11_SSID          pDot11Ssid;
    PDOT11_BSSID_LIST    pDesiredBssidList;
    DOT11_BSS_TYPE       dot11BssType;
    DWORD                dwOptions;
};

namespace {

using std::wstring;
using std::vector;
using std::map;

constexpr UINT WM_TRAYICON = WM_APP + 1;
constexpr UINT TRAY_ID = 1;

enum class NetIcon { Disconnected, Available, Connected };

struct AvailNet {
    wstring ssid;
    wstring profile;   // saved profile name (empty = no saved profile)
    ULONG   signal = 0;
    bool    security = false;
    bool    connected = false;
    DOT11_AUTH_ALGORITHM auth = DOT11_AUTH_ALGO_80211_OPEN;
};

// ---------------------------------------------------------------- globals
HINSTANCE g_hInst = nullptr;
HWND g_hMain = nullptr;
HWND g_hAvail = nullptr;
HWND g_hStatus = nullptr;
HWND g_hBandwidth = nullptr;
HWND g_hBtnPerm = nullptr;
bool g_permBtnShown = false;

HFONT g_font = nullptr;
HICON g_iconAvail = nullptr;
HICON g_iconConn = nullptr;
HICON g_iconDisc = nullptr;
HICON g_iconWin = nullptr;

bool g_trayAdded = false;
bool g_welcomed = false;
bool g_hideHintShown = false;
UINT g_taskbarCreated = 0;
NetIcon g_lastIcon = NetIcon::Disconnected;
bool g_trayIconSet = false;
wstring g_lastTooltip;

HANDLE g_wlan = nullptr;
GUID   g_ifaceGuid{};
bool   g_haveIface = false;
WLAN_INTERFACE_STATE g_ifaceState = wlan_interface_state_not_ready;

// real-time bandwidth tracking
bool      g_bwHaveSample = false;
GUID      g_bwGuid{};
ULONG64   g_bwLastIn = 0;
ULONG64   g_bwLastOut = 0;
ULONGLONG g_bwLastTick = 0;

vector<wstring> g_priority;      // top = highest priority
vector<wstring> g_neverConnect;  // blocked from auto-connect
vector<AvailNet> g_avail;
map<wstring, ULONGLONG> g_failCooldown; // ssid -> expiry tick (ms)

struct PendingConnect {
    wstring ssid;
    ULONGLONG deadline = 0;
} g_pending;

bool g_locationBlocked = false; // Windows denied the network list (Location Services off)
bool g_locationWarned = false;

wstring g_lastConnectedSsid;
wstring g_attemptSsid;
ULONGLONG g_attemptTime = 0;
ULONGLONG g_noInternetSince = 0;

int g_dragFrom = -1;
bool g_busy = false;

HWND g_hPrioEdit = nullptr;
int g_prioEditRow = -1;
wstring g_prioEditSsid;
WNDPROC g_origPrioEditProc = nullptr;
bool g_prioEditFinishing = false;

// dialog results
wstring g_pwdSsid, g_pwdResult;
struct HiddenInfo { wstring ssid, password; bool open = false; } g_hidden;

// ---------------------------------------------------------------- utils
ULONGLONG NowMs() { return GetTickCount64(); }

wstring ErrMsg(DWORD code) {
    wchar_t* buf = nullptr;
    DWORD n = FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM |
                                 FORMAT_MESSAGE_IGNORE_INSERTS,
                             nullptr, code, 0, (LPWSTR)&buf, 0, nullptr);
    wstring r = (n && buf) ? wstring(buf, n) : (L"error " + std::to_wstring(code));
    if (buf) LocalFree(buf);
    while (!r.empty() && (r.back() == L'\n' || r.back() == L'\r')) r.pop_back();
    return r;
}

std::string ToUtf8(const wstring& s) {
    if (s.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, s.c_str(), (int)s.size(), nullptr, 0, nullptr, nullptr);
    if (n <= 0) return {};
    std::string r(n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, s.c_str(), (int)s.size(), &r[0], n, nullptr, nullptr);
    return r;
}

wstring FromUtf8(const char* p, size_t n) {
    if (!n) return {};
    int len = MultiByteToWideChar(CP_UTF8, 0, p, (int)n, nullptr, 0);
    if (!len) { // not valid UTF-8, fall back to ANSI
        len = MultiByteToWideChar(CP_ACP, 0, p, (int)n, nullptr, 0);
        wstring r(len, L'\0');
        MultiByteToWideChar(CP_ACP, 0, p, (int)n, &r[0], len);
        return r;
    }
    wstring r(len, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, p, (int)n, &r[0], len);
    return r;
}

wstring SsidToString(const DOT11_SSID& s) {
    if (s.uSSIDLength == 0) return {};
    const char* p = reinterpret_cast<const char*>(s.ucSSID);
    return FromUtf8(p, s.uSSIDLength);
}

wstring XmlEscape(const wstring& s) {
    wstring r;
    for (wchar_t c : s) {
        switch (c) {
            case L'&':  r += L"&amp;"; break;
            case L'<':  r += L"&lt;"; break;
            case L'>':  r += L"&gt;"; break;
            case L'"':  r += L"&quot;"; break;
            case L'\'': r += L"&apos;"; break;
            default:    r += c; break;
        }
    }
    return r;
}

// ---------------------------------------------------------------- config
wstring ConfigDir() {
    wchar_t dir[MAX_PATH] = {};
    if (SUCCEEDED(SHGetFolderPathW(nullptr, CSIDL_LOCAL_APPDATA, nullptr, 0, dir)) && dir[0])
        return wstring(dir) + L"\\WifiReconnector";
    wchar_t mod[MAX_PATH] = {};
    GetModuleFileNameW(nullptr, mod, MAX_PATH);
    wstring m(mod);
    auto pos = m.find_last_of(L"\\/");
    return pos == wstring::npos ? L"." : m.substr(0, pos);
}

wstring ConfigPath() { return ConfigDir() + L"\\config.txt"; }
wstring NeverPath()  { return ConfigDir() + L"\\never.txt"; }

vector<wstring> ReadLines(const wstring& path) {
    vector<wstring> out;
    HANDLE f = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) return out;
    DWORD sz = GetFileSize(f, nullptr);
    if (sz != 0 && sz != INVALID_FILE_SIZE) {
        std::string data(sz, '\0');
        DWORD rd = 0;
        if (ReadFile(f, &data[0], sz, &rd, nullptr) && rd) {
            data.resize(rd);
            size_t start = 0;
            while (start < data.size()) {
                size_t nl = data.find('\n', start);
                size_t end = (nl == std::string::npos) ? data.size() : nl;
                std::string line = data.substr(start, end - start);
                while (!line.empty() &&
                       (line.back() == '\r' || line.back() == ' ' || line.back() == '\t'))
                    line.pop_back();
                if (!line.empty() && line[0] != '#')
                    out.push_back(FromUtf8(line.c_str(), line.size()));
                start = end + 1;
            }
        }
    }
    CloseHandle(f);
    return out;
}

void WriteLines(const wstring& path, const char* header, const vector<wstring>& lines) {
    size_t pos = path.find_last_of(L"\\/");
    if (pos != wstring::npos) CreateDirectoryW(path.substr(0, pos).c_str(), nullptr);
    HANDLE f = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) return;
    std::string out = header;
    for (const auto& s : lines) { out += ToUtf8(s); out += '\n'; }
    DWORD wr = 0;
    WriteFile(f, out.data(), (DWORD)out.size(), &wr, nullptr);
    CloseHandle(f);
}

void LoadPriority() { g_priority = ReadLines(ConfigPath()); }

void SavePriority() {
    WriteLines(ConfigPath(), "# wifi-reconnector priority list (top = highest priority, one SSID per line)\n",
               g_priority);
}

void LoadNever() { g_neverConnect = ReadLines(NeverPath()); }

void SaveNever() {
    WriteLines(NeverPath(), "# networks the tool must never auto-connect to (one SSID per line)\n",
               g_neverConnect);
}

// ---------------------------------------------------------------- icons
HICON LoadPngIcon(int resId, int size) {
    HRSRC rc = FindResourceW(g_hInst, MAKEINTRESOURCEW(resId), RT_RCDATA);
    if (!rc) return nullptr;
    HGLOBAL hg = LoadResource(g_hInst, rc);
    if (!hg) return nullptr;
    const void* data = LockResource(hg);
    DWORD len = SizeofResource(g_hInst, rc);
    if (!data || !len) return nullptr;
    HGLOBAL buf = GlobalAlloc(GMEM_MOVEABLE, len);
    if (!buf) return nullptr;
    void* locked = GlobalLock(buf);
    if (!locked) {
        GlobalFree(buf);
        return nullptr;
    }
    memcpy(locked, data, len);
    GlobalUnlock(buf);
    IStream* stream = nullptr;
    HICON icon = nullptr;
    if (SUCCEEDED(CreateStreamOnHGlobal(buf, TRUE, &stream)) && stream) {
        Gdiplus::Image* img = Gdiplus::Image::FromStream(stream);
        if (img && img->GetLastStatus() == Gdiplus::Ok) {
            Gdiplus::Bitmap dst(size, size, PixelFormat32bppARGB);
            Gdiplus::Graphics g(&dst);
            g.SetInterpolationMode(Gdiplus::InterpolationModeHighQualityBicubic);
            g.DrawImage(img, 0, 0, size, size);
            dst.GetHICON(&icon);
        }
        delete img;
        stream->Release();
    } else {
        GlobalFree(buf);
    }
    return icon;
}

// ---------------------------------------------------------------- tray
NOTIFYICONDATAW MakeNid() {
    NOTIFYICONDATAW nid{};
    nid.cbSize = sizeof(nid);
    nid.hWnd = g_hMain;
    nid.uID = TRAY_ID;
    nid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
    nid.uCallbackMessage = WM_TRAYICON;
    nid.hIcon = g_iconDisc ? g_iconDisc : LoadIconW(nullptr, IDI_INFORMATION);
    wcsncpy(nid.szTip, L"WiFi Reconnector", 127);
    return nid;
}

void SetTray(NetIcon s, const wstring& tip) {
    g_lastIcon = s;
    g_lastTooltip = tip;
    if (!g_trayAdded) return;
    HICON ic = g_iconDisc;
    if (s == NetIcon::Connected) ic = g_iconConn;
    else if (s == NetIcon::Available) ic = g_iconAvail;
    if (!ic) ic = LoadIconW(nullptr, IDI_INFORMATION);
    NOTIFYICONDATAW nid = MakeNid();
    nid.hIcon = ic;
    wcsncpy(nid.szTip, tip.c_str(), 127);
    nid.szTip[127] = L'\0';
    Shell_NotifyIconW(NIM_MODIFY, &nid);
    g_trayIconSet = true;
}

void Balloon(const wstring& text) {
    if (!g_trayAdded) return;
    NOTIFYICONDATAW nid{};
    nid.cbSize = sizeof(nid);
    nid.hWnd = g_hMain;
    nid.uID = TRAY_ID;
    nid.uFlags = NIF_INFO; // never overwrite current icon or tooltip
    nid.dwInfoFlags = NIIF_INFO;
    wcsncpy(nid.szInfo, text.c_str(), 255);
    nid.szInfo[255] = L'\0';
    wcsncpy(nid.szInfoTitle, L"WiFi Reconnector", 63);
    nid.szInfoTitle[63] = L'\0';
    nid.uTimeout = 8000;
    Shell_NotifyIconW(NIM_MODIFY, &nid);
}

void AddTrayIcon() {
    if (g_trayAdded || !g_hMain) return;
    NOTIFYICONDATAW nid = MakeNid();
    if (!Shell_NotifyIconW(NIM_ADD, &nid)) return; // timer keeps retrying
    g_trayAdded = true;
    if (!g_welcomed) {
        g_welcomed = true;
        Balloon(L"WiFi Reconnector is running here. Right-click for menu, double-click to show/hide.");
    }
}

void RemoveTrayIcon() {
    if (!g_trayAdded) return;
    NOTIFYICONDATAW nid = MakeNid();
    Shell_NotifyIconW(NIM_DELETE, &nid);
    g_trayAdded = false;
}

void ShowMain() {
    ShowWindow(g_hMain, SW_SHOW);
    ShowWindow(g_hMain, SW_RESTORE);
    SetForegroundWindow(g_hMain);
}

void ToggleMain() {
    if (IsWindowVisible(g_hMain) && !IsIconic(g_hMain)) ShowWindow(g_hMain, SW_HIDE);
    else ShowMain();
}

void ShowTrayMenu(HWND h) {
    POINT pt;
    GetCursorPos(&pt);
    SetForegroundWindow(h);
    HMENU m = CreatePopupMenu();
    AppendMenuW(m, MF_STRING, IDM_TOGGLE,
                (IsWindowVisible(h) && !IsIconic(h)) ? L"Hide" : L"Show");
    AppendMenuW(m, MF_STRING, IDM_REFRESH, L"Refresh");
    if (g_locationBlocked)
        AppendMenuW(m, MF_STRING, IDM_LOCATION, L"Wi-Fi list blocked - open Location settings");
    AppendMenuW(m, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(m, MF_STRING, IDM_QUIT, L"Exit");
    TrackPopupMenu(m, TPM_RIGHTBUTTON | TPM_LEFTALIGN | TPM_BOTTOMALIGN, pt.x, pt.y, 0, h, nullptr);
    DestroyMenu(m);
    PostMessageW(h, WM_NULL, 0, 0);
}

// ---------------------------------------------------------------- wlan layer
bool EnsureWlan() {
    if (g_wlan) return true;
    DWORD ver = 0;
    if (WlanOpenHandle(2, nullptr, &ver, &g_wlan) != ERROR_SUCCESS) {
        g_wlan = nullptr;
        return false;
    }
    return true;
}

void DropWlan() {
    if (g_wlan) { WlanCloseHandle(g_wlan, nullptr); g_wlan = nullptr; }
    g_haveIface = false;
}

bool RefreshInterfaceGuid() {
    g_haveIface = false;
    g_ifaceState = wlan_interface_state_not_ready;
    if (!EnsureWlan()) return false;
    PWLAN_INTERFACE_INFO_LIST ifs = nullptr;
    DWORD r = WlanEnumInterfaces(g_wlan, nullptr, &ifs);
    if (r != ERROR_SUCCESS || !ifs || ifs->dwNumberOfItems == 0) {
        if (ifs) WlanFreeMemory(ifs);
        if (r == ERROR_SERVICE_NOT_ACTIVE) DropWlan();
        return false;
    }
    g_ifaceGuid = ifs->InterfaceInfo[0].InterfaceGuid;
    g_ifaceState = ifs->InterfaceInfo[0].isState;
    WlanFreeMemory(ifs);
    g_haveIface = true;
    return true;
}

wstring FormatRate(double bps) {
    wchar_t buf[64] = {};
    if (bps < 1024.0)
        swprintf(buf, 64, L"%.0f B/s", bps);
    else if (bps < 1024.0 * 1024.0)
        swprintf(buf, 64, L"%.1f KB/s", bps / 1024.0);
    else if (bps < 1024.0 * 1024.0 * 1024.0)
        swprintf(buf, 64, L"%.2f MB/s", bps / (1024.0 * 1024.0));
    else
        swprintf(buf, 64, L"%.2f GB/s", bps / (1024.0 * 1024.0 * 1024.0));
    return buf;
}

void UpdateBandwidth() {
    if (!g_hBandwidth) return;
    if (!g_haveIface) {
        g_bwHaveSample = false;
        SetWindowTextW(g_hBandwidth, L"Wi-Fi Bandwidth:  --");
        return;
    }
    NET_LUID luid{};
    if (ConvertInterfaceGuidToLuid(&g_ifaceGuid, &luid) != NO_ERROR) {
        g_bwHaveSample = false;
        SetWindowTextW(g_hBandwidth, L"Wi-Fi Bandwidth:  --");
        return;
    }
    MIB_IF_ROW2 row{};
    row.InterfaceLuid = luid;
    if (GetIfEntry2(&row) != NO_ERROR) {
        g_bwHaveSample = false;
        SetWindowTextW(g_hBandwidth, L"Wi-Fi Bandwidth:  --");
        return;
    }
    ULONGLONG now = NowMs();
    if (!g_bwHaveSample || !IsEqualGUID(g_bwGuid, g_ifaceGuid) || now <= g_bwLastTick) {
        g_bwHaveSample = true;
        g_bwGuid = g_ifaceGuid;
        g_bwLastIn = row.InOctets;
        g_bwLastOut = row.OutOctets;
        g_bwLastTick = now;
        SetWindowTextW(g_hBandwidth, L"Wi-Fi Bandwidth:  Download: 0 B/s  |  Upload: 0 B/s");
        return;
    }
    double dt = double(now - g_bwLastTick) / 1000.0;
    double downBps = (row.InOctets >= g_bwLastIn) ? double(row.InOctets - g_bwLastIn) / dt : 0.0;
    double upBps   = (row.OutOctets >= g_bwLastOut) ? double(row.OutOctets - g_bwLastOut) / dt : 0.0;
    g_bwLastIn = row.InOctets;
    g_bwLastOut = row.OutOctets;
    g_bwLastTick = now;
    wstring text = L"Wi-Fi Bandwidth:  Download: " + FormatRate(downBps) +
                   L"  |  Upload: " + FormatRate(upBps);
    SetWindowTextW(g_hBandwidth, text.c_str());
}

bool GetProfileNames(vector<wstring>& out) {
    out.clear();
    if (!g_wlan || !g_haveIface) return false;
    PWLAN_PROFILE_INFO_LIST list = nullptr;
    if (WlanGetProfileList(g_wlan, &g_ifaceGuid, nullptr, &list) != ERROR_SUCCESS || !list)
        return false;
    for (DWORD i = 0; i < list->dwNumberOfItems; i++)
        out.push_back(list->ProfileInfo[i].strProfileName);
    WlanFreeMemory(list);
    return true;
}

bool QueryNlmInternet(const GUID& guid, bool* hasInternet) {
    *hasInternet = false;
    INetworkListManager* mgr = nullptr;
    if (FAILED(CoCreateInstance(CLSID_NetworkListManager, nullptr, CLSCTX_ALL,
                                IID_INetworkListManager, reinterpret_cast<void**>(&mgr))) || !mgr)
        return false;
    IEnumNetworkConnections* en = nullptr;
    HRESULT hr = mgr->GetNetworkConnections(&en);
    bool found = false;
    if (SUCCEEDED(hr) && en) {
        ULONG got = 0;
        INetworkConnection* c = nullptr;
        while (en->Next(1, &c, &got) == S_OK && c) {
            GUID g{};
            if (SUCCEEDED(c->GetAdapterId(&g)) && IsEqualGUID(g, guid)) {
                INetwork* net = nullptr;
                if (SUCCEEDED(c->GetNetwork(&net)) && net) {
                    VARIANT_BOOL b = VARIANT_FALSE;
                    if (SUCCEEDED(net->get_IsConnectedToInternet(&b))) {
                        *hasInternet = (b == VARIANT_TRUE);
                        found = true;
                    }
                    net->Release();
                }
            }
            c->Release();
            if (found) break;
        }
        en->Release();
    }
    mgr->Release();
    return found;
}

bool InterfaceHasInternet(const GUID& guid) {
    bool result = false;
    if (QueryNlmInternet(guid, &result)) return result;
    return InternetGetConnectedState(nullptr, 0) != FALSE; // fallback: global state
}

void ClearSecret(wstring& s) {
    if (!s.empty()) {
        SecureZeroMemory(&s[0], s.size() * sizeof(wchar_t));
        s.clear();
    }
}

// ---------------------------------------------------------------- profiles
wstring BuildProfileXml(const wstring& ssid, const wstring& key, bool hidden, bool open,
                        DOT11_AUTH_ALGORITHM auth = DOT11_AUTH_ALGO_RSNA_PSK) {
    wstring authStr = L"WPA2PSK";
    wstring encStr = L"AES";
    if (open) {
        authStr = L"open";
        encStr = L"none";
    } else if (auth == DOT11_AUTH_ALGO_WPA_PSK) {
        authStr = L"WPAPSK";
        encStr = L"TKIP";
    } else if (auth == 9) { // DOT11_AUTH_ALGO_WPA3_SAE
        authStr = L"WPA3SAE";
        encStr = L"AES";
    }
    wstring xml = L"<?xml version=\"1.0\"?>\n"
        L"<WLANProfile xmlns=\"http://www.microsoft.com/networking/WLAN/profile/v1\">\n"
        L"<name>" + XmlEscape(ssid) + L"</name>\n<SSIDConfig>\n<SSID>\n<name>" +
        XmlEscape(ssid) + L"</name>\n</SSID>\n";
    if (hidden) xml += L"<nonBroadcast>true</nonBroadcast>\n";
    xml += L"</SSIDConfig>\n<connectionType>ESS</connectionType>\n<connectionMode>auto</connectionMode>\n"
           L"<MSM>\n<security>\n<authEncryption>\n<authentication>" + authStr +
           L"</authentication>\n<encryption>" + encStr +
           L"</encryption>\n<useOneX>false</useOneX>\n</authEncryption>\n";
    if (!open) {
        xml += L"<sharedKey>\n<keyType>passPhrase</keyType>\n<protected>false</protected>\n<keyMaterial>" +
               XmlEscape(key) + L"</keyMaterial>\n</sharedKey>\n";
    }
    xml += L"</security>\n</MSM>\n</WLANProfile>";
    return xml;
}

bool SetProfileXml(const wstring& xml, wstring& err) {
    DWORD reason = 0;
    DWORD r = WlanSetProfile(g_wlan, &g_ifaceGuid, WLAN_PROFILE_USER, xml.c_str(),
                             nullptr, TRUE, nullptr, &reason);
    if (r == ERROR_SUCCESS) return true;
    wchar_t buf[512] = {};
    if (reason && WlanReasonCodeToString(reason, 512, buf, nullptr) == ERROR_SUCCESS && buf[0])
        err = buf;
    else
        err = ErrMsg(r);
    return false;
}

bool ConnectProfile(const wstring& profile, const wstring& ssid, bool hidden) {
    if (!g_wlan || !g_haveIface) {
        SetDlgItemTextW(g_hMain, IDC_STATUS, L"No Wi-Fi adapter available.");
        return false;
    }
    WlanConnectParams p{};
    p.wlanConnectionMode = wlan_connection_mode_profile;
    p.strProfile = profile.c_str();
    p.dot11BssType = dot11_BSS_type_infrastructure;
    if (hidden) p.dwOptions = WLAN_CONNECTION_HIDDEN_NETWORK;
    DWORD r = WlanConnect(g_wlan, &g_ifaceGuid,
                          reinterpret_cast<PWLAN_CONNECTION_PARAMETERS>(&p), nullptr);
    if (r == ERROR_SUCCESS) {
        SetDlgItemTextW(g_hMain, IDC_STATUS, (L"Connecting to \"" + ssid + L"\" ...").c_str());
        g_attemptSsid = ssid;
        g_attemptTime = NowMs();
        return true;
    }
    if (r == ERROR_ACCESS_DENIED) {
        g_locationBlocked = true;
        SetDlgItemTextW(g_hMain, IDC_STATUS,
            L"Windows blocked the connection. Check Location Services (Settings > Privacy & security > Location).");
        return false;
    }
    SetDlgItemTextW(g_hMain, IDC_STATUS, (L"Connect to \"" + ssid + L"\" failed: " + ErrMsg(r)).c_str());
    g_failCooldown[ssid] = NowMs() + 90000;
    return false;
}

// ---------------------------------------------------------------- list views
void AddColumn(HWND lv, int i, const wchar_t* text, int width) {
    LVCOLUMNW c{};
    c.mask = LVCF_TEXT | LVCF_WIDTH;
    c.cx = width;
    c.pszText = const_cast<LPWSTR>(text);
    ListView_InsertColumn(lv, i, &c);
}

void SetCell(HWND lv, int row, int col, const wchar_t* text) {
    LVITEMW it{};
    it.mask = LVIF_TEXT;
    it.iItem = row;
    it.iSubItem = col;
    it.pszText = const_cast<LPWSTR>(text);
    if (col == 0) ListView_InsertItem(lv, &it);
    else ListView_SetItem(lv, &it);
}

void SelectRow(HWND lv, int row) {
    if (row < 0) return;
    ListView_SetItemState(lv, row, LVIS_SELECTED | LVIS_FOCUSED,
                          LVIS_SELECTED | LVIS_FOCUSED);
    ListView_EnsureVisible(lv, row, FALSE);
}

LPARAM LvGetItemData(HWND lv, int row) {
    LVITEMW it{};
    it.mask = LVIF_PARAM;
    it.iItem = row;
    if (!ListView_GetItem(lv, &it)) return 0;
    return it.lParam;
}

void LvSetItemData(HWND lv, int row, LPARAM data) {
    LVITEMW it{};
    it.mask = LVIF_PARAM;
    it.iItem = row;
    it.lParam = data;
    ListView_SetItem(lv, &it);
}

wstring SecurityText(DOT11_AUTH_ALGORITHM a) {
    switch (a) {
        case DOT11_AUTH_ALGO_80211_OPEN:     return L"Open";
        case DOT11_AUTH_ALGO_80211_SHARED_KEY: return L"Shared key";
        case DOT11_AUTH_ALGO_WPA:            return L"WPA-Enterprise";
        case DOT11_AUTH_ALGO_WPA_PSK:        return L"WPA-Personal";
        case DOT11_AUTH_ALGO_RSNA:           return L"WPA2-Enterprise";
        case DOT11_AUTH_ALGO_RSNA_PSK:       return L"WPA2-Personal";
        case 8:                              return L"WPA3-Enterprise";
        case 9:                              return L"WPA3-SAE";
        default:                             return L"Other";
    }
}

int PriorityNumber(const wstring& ssid) {
    auto it = std::find(g_priority.begin(), g_priority.end(), ssid);
    return it == g_priority.end() ? 0 : int(it - g_priority.begin()) + 1;
}

void RefreshPriorityColumn() {
    for (size_t i = 0; i < g_avail.size(); i++) {
        int p = PriorityNumber(g_avail[i].ssid);
        SetCell(g_hAvail, (int)i, 4, p ? std::to_wstring(p).c_str() : L"");
    }
}

void AddToPriority(const wstring& ssid) {
    if (ssid.empty() || PriorityNumber(ssid)) return;
    auto never = std::find(g_neverConnect.begin(), g_neverConnect.end(), ssid);
    if (never != g_neverConnect.end()) { // explicit add re-allows a blocked network
        g_neverConnect.erase(never);
        SaveNever();
    }
    g_priority.push_back(ssid);
    SavePriority();
    RefreshPriorityColumn();
}

// Drop dragged row onto another row: it takes the priority position at that
// height (count of numbered rows above the drop point). Dropping on empty
// space appends at the end (lowest priority).
void PrioDragDrop(int fromRow, int toRow) {
    if (fromRow < 0 || fromRow >= (int)g_avail.size()) return;
    wstring ssid = g_avail[fromRow].ssid;
    size_t target = 0;
    int limit = (toRow >= 0) ? toRow : (int)g_avail.size();
    for (int i = 0; i < limit && i < (int)g_avail.size(); i++)
        if (PriorityNumber(g_avail[i].ssid)) target++;
    auto it = std::find(g_priority.begin(), g_priority.end(), ssid);
    if (it != g_priority.end()) {
        size_t src = size_t(it - g_priority.begin());
        g_priority.erase(it);
        if (src < target) target--;
    } else if (std::find(g_neverConnect.begin(), g_neverConnect.end(), ssid) !=
               g_neverConnect.end()) {
        return; // blocked network: use "Allow auto-connect" instead
    }
    if (target > g_priority.size()) target = g_priority.size();
    g_priority.insert(g_priority.begin() + target, ssid);
    SavePriority();
    RefreshPriorityColumn();
    SetDlgItemTextW(g_hMain, IDC_STATUS,
        (L"Priority of \"" + ssid + L"\" set to " + std::to_wstring(target + 1) +
         L" (lower number = higher priority).").c_str());
}

void SyncPriorityWithProfiles() {
    vector<wstring> profs;
    if (!GetProfileNames(profs)) return;
    g_priority.erase(std::remove_if(g_priority.begin(), g_priority.end(),
        [&](const wstring& s) {
            return std::find(profs.begin(), profs.end(), s) == profs.end();
        }), g_priority.end());
    for (const auto& p : profs) {
        if (std::find(g_neverConnect.begin(), g_neverConnect.end(), p) != g_neverConnect.end())
            continue; // blocked: keep it out of the priority list
        if (std::find(g_priority.begin(), g_priority.end(), p) == g_priority.end())
            g_priority.push_back(p);
    }
    SavePriority();
    RefreshPriorityColumn();
}

void SetPriorityNumber(const wstring& ssid, int newPrio) {
    if (ssid.empty()) return;
    auto it = std::find(g_priority.begin(), g_priority.end(), ssid);
    if (newPrio <= 0) {
        if (it != g_priority.end()) {
            g_priority.erase(it);
            SavePriority();
            RefreshPriorityColumn();
        }
        SetDlgItemTextW(g_hMain, IDC_STATUS,
            (L"\"" + ssid + L"\" removed from auto-reconnect priority.").c_str());
        return;
    }
    auto never = std::find(g_neverConnect.begin(), g_neverConnect.end(), ssid);
    if (never != g_neverConnect.end()) {
        g_neverConnect.erase(never);
        SaveNever();
    }
    if (it != g_priority.end()) g_priority.erase(it);
    size_t target = (size_t)(newPrio - 1);
    if (target > g_priority.size()) target = g_priority.size();
    g_priority.insert(g_priority.begin() + target, ssid);
    SavePriority();
    RefreshPriorityColumn();
    SetDlgItemTextW(g_hMain, IDC_STATUS,
        (L"Priority of \"" + ssid + L"\" set to " + std::to_wstring(target + 1) +
         L" (lower number = higher priority).").c_str());
}

void FinishPrioEdit(bool commit) {
    if (!g_hPrioEdit || g_prioEditFinishing) return;
    g_prioEditFinishing = true;
    HWND ed = g_hPrioEdit;
    wstring ssid = g_prioEditSsid;
    wchar_t buf[32] = {};
    if (commit) GetWindowTextW(ed, buf, 32);
    g_hPrioEdit = nullptr;
    g_prioEditRow = -1;
    g_prioEditSsid.clear();
    DestroyWindow(ed);
    g_prioEditFinishing = false;

    if (commit && !ssid.empty()) {
        wstring s(buf);
        while (!s.empty() && (s.front() == L' ' || s.front() == L'\t')) s.erase(s.begin());
        while (!s.empty() && (s.back() == L' ' || s.back() == L'\t')) s.pop_back();
        if (s.empty()) {
            SetPriorityNumber(ssid, 0);
        } else {
            wchar_t* endp = nullptr;
            long val = wcstol(s.c_str(), &endp, 10);
            if (endp && *endp == L'\0' && val >= 0) {
                SetPriorityNumber(ssid, (int)val);
            } else {
                SetDlgItemTextW(g_hMain, IDC_STATUS,
                    L"Enter a positive priority number, or leave blank to remove.");
            }
        }
    }
}

LRESULT CALLBACK PrioEditProc(HWND h, UINT m, WPARAM w, LPARAM l) {
    if (m == WM_GETDLGCODE) return DLGC_WANTALLKEYS;
    if (m == WM_KEYDOWN) {
        if (w == VK_RETURN) { FinishPrioEdit(true); return 0; }
        if (w == VK_ESCAPE) { FinishPrioEdit(false); return 0; }
    }
    if (m == WM_KILLFOCUS) {
        FinishPrioEdit(true);
        return 0;
    }
    return CallWindowProcW(g_origPrioEditProc, h, m, w, l);
}

void BeginPrioEdit(int row) {
    FinishPrioEdit(true);
    if (row < 0 || row >= (int)g_avail.size()) return;
    int idx = (int)LvGetItemData(g_hAvail, row);
    if (idx < 0 || idx >= (int)g_avail.size()) return;

    RECT rc{};
    if (!ListView_GetSubItemRect(g_hAvail, row, 4, LVIR_BOUNDS, &rc)) return;
    RECT lvRc{};
    GetClientRect(g_hAvail, &lvRc);
    if (rc.bottom <= lvRc.top || rc.top >= lvRc.bottom) return;

    g_prioEditRow = row;
    g_prioEditSsid = g_avail[idx].ssid;
    int p = PriorityNumber(g_prioEditSsid);
    wstring cur = p ? std::to_wstring(p) : L"";

    g_hPrioEdit = CreateWindowExW(
        0, L"EDIT", cur.c_str(),
        WS_CHILD | WS_VISIBLE | WS_BORDER | ES_AUTOHSCROLL | ES_NUMBER,
        rc.left, rc.top, rc.right - rc.left, rc.bottom - rc.top,
        g_hAvail, nullptr, g_hInst, nullptr);
    if (!g_hPrioEdit) {
        g_prioEditRow = -1;
        g_prioEditSsid.clear();
        return;
    }
    SendMessageW(g_hPrioEdit, WM_SETFONT, (WPARAM)g_font, TRUE);
    SendMessageW(g_hPrioEdit, EM_SETLIMITTEXT, 4, 0);
    g_origPrioEditProc = reinterpret_cast<WNDPROC>(
        SetWindowLongPtrW(g_hPrioEdit, GWLP_WNDPROC, reinterpret_cast<LONG_PTR>(PrioEditProc)));
    SetFocus(g_hPrioEdit);
    SendMessageW(g_hPrioEdit, EM_SETSEL, 0, -1);
}

void UpdatePermButton() {
    if (!g_hBtnPerm || !g_hMain) return;
    bool shouldShow = g_locationBlocked;
    if (shouldShow == g_permBtnShown) return;
    g_permBtnShown = shouldShow;
    ShowWindow(g_hBtnPerm, shouldShow ? SW_SHOW : SW_HIDE);
    EnableWindow(g_hBtnPerm, shouldShow ? TRUE : FALSE);
    RECT rc{0, 0, 500, shouldShow ? 370 : 334};
    AdjustWindowRect(&rc, WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX, FALSE);
    SetWindowPos(g_hMain, nullptr, 0, 0, rc.right - rc.left, rc.bottom - rc.top,
                 SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE);
}

void OpenLocationSettings() {
    ShellExecuteW(nullptr, L"open", L"ms-settings:privacy-location", nullptr, nullptr, SW_SHOW);
    SetDlgItemTextW(g_hMain, IDC_STATUS,
        L"Turn on \"Location services\" and \"Let desktop apps access your location\" - the list will refresh automatically.");
}

void RebuildAvailList(const GUID& guid, const wstring& connectedSsid) {
    if (g_hPrioEdit) return; // don't disrupt inline priority editing

    // remember current selection
    wstring selSsid;
    int oldSel = (int)ListView_GetNextItem(g_hAvail, -1, LVNI_SELECTED);
    if (oldSel >= 0) {
        int idx = (int)LvGetItemData(g_hAvail, oldSel);
        if (idx >= 0 && idx < (int)g_avail.size()) selSsid = g_avail[idx].ssid;
    }

    bool wasBlocked = g_locationBlocked;
    g_avail.clear();
    PWLAN_AVAILABLE_NETWORK_LIST nl = nullptr;
    DWORD rr = WlanGetAvailableNetworkList(g_wlan, &guid, 0, nullptr, &nl);
    if (rr == ERROR_ACCESS_DENIED) {
        // Windows 11 24H2+ gates Wi-Fi scanning behind Location Services;
        // fall back to listing saved Windows Wi-Fi profiles so priorities stay manageable.
        g_locationBlocked = true;
        if (!g_locationWarned) {
            g_locationWarned = true;
            Balloon(L"Location Services is off: showing saved profiles only. Enable Location Services to scan nearby networks.");
        }
        vector<wstring> profs;
        if (GetProfileNames(profs)) {
            for (const auto& p : profs) {
                AvailNet a;
                a.ssid = p;
                a.profile = p;
                a.connected = (!connectedSsid.empty() && p == connectedSsid);
                g_avail.push_back(a);
            }
            std::sort(g_avail.begin(), g_avail.end(), [](const AvailNet& a, const AvailNet& b) {
                int pa = PriorityNumber(a.ssid);
                int pb = PriorityNumber(b.ssid);
                if (pa && pb) return pa < pb;
                if (pa != pb) return pa != 0;
                return a.ssid < b.ssid;
            });
        }
    } else if (rr == ERROR_SUCCESS && nl) {
        g_locationBlocked = false;
        for (DWORD i = 0; i < nl->dwNumberOfItems; i++) {
            const WLAN_AVAILABLE_NETWORK& n = nl->Network[i];
            if (n.dot11Ssid.uSSIDLength == 0) continue;
            AvailNet a;
            a.ssid = SsidToString(n.dot11Ssid);
            a.profile = n.strProfileName[0] ? n.strProfileName : L"";
            a.signal = n.wlanSignalQuality;
            a.security = n.bSecurityEnabled != FALSE;
            a.auth = n.dot11DefaultAuthAlgorithm;
            a.connected = (n.dwFlags & WLAN_AVAILABLE_NETWORK_CONNECTED) != 0;
            auto it = std::find_if(g_avail.begin(), g_avail.end(),
                                   [&](const AvailNet& x) { return x.ssid == a.ssid; });
            if (it != g_avail.end()) {
                if (it->signal < a.signal) *it = a;
                continue;
            }
            g_avail.push_back(a);
        }
        WlanFreeMemory(nl);
        std::sort(g_avail.begin(), g_avail.end(),
                  [](const AvailNet& a, const AvailNet& b) { return a.signal > b.signal; });
    }

    ListView_DeleteAllItems(g_hAvail);
    int selRow = -1;
    for (size_t i = 0; i < g_avail.size(); i++) {
        const AvailNet& a = g_avail[i];
        SetCell(g_hAvail, (int)i, 0, a.ssid.c_str());
        SetCell(g_hAvail, (int)i, 1,
                g_locationBlocked ? L"-" : (std::to_wstring(a.signal) + L"%").c_str());
        SetCell(g_hAvail, (int)i, 2,
                g_locationBlocked ? L"Saved profile" : SecurityText(a.auth).c_str());
        wstring st;
        if (a.ssid == connectedSsid) st = L"Connected";
        else if (!a.profile.empty()) st = L"Saved";
        SetCell(g_hAvail, (int)i, 3, st.c_str());
        int p = PriorityNumber(a.ssid);
        SetCell(g_hAvail, (int)i, 4, p ? std::to_wstring(p).c_str() : L"");
        LvSetItemData(g_hAvail, (int)i, (LPARAM)i);
        if (!selSsid.empty() && a.ssid == selSsid) selRow = (int)i;
    }
    SelectRow(g_hAvail, selRow);
    UpdatePermButton();
    if (wasBlocked && !g_locationBlocked) {
        SetDlgItemTextW(g_hMain, IDC_STATUS, L"Permissions enabled - network list updated.");
    } else if (g_locationBlocked && !wasBlocked) {
        SetDlgItemTextW(g_hMain, IDC_STATUS,
            L"Location Services is off: showing saved profiles only. Click \"Enable permissions for this program\" below.");
    }
}

// ---------------------------------------------------------------- monitor
void AutoConnect(const GUID& guid) {
    if (!g_pending.ssid.empty()) return; // a manual connect is being verified
    ULONGLONG now = NowMs();
    if (!g_attemptSsid.empty()) {
        if (now - g_attemptTime < 20000) return; // attempt still in progress
        g_failCooldown[g_attemptSsid] = now + 90000; // timed out: cool down
        g_attemptSsid.clear();
    }
    for (auto it = g_failCooldown.begin(); it != g_failCooldown.end();) {
        if (now >= it->second) it = g_failCooldown.erase(it); else ++it;
    }
    for (const auto& ssid : g_priority) {
        if (g_failCooldown.count(ssid)) continue;
        if (std::find(g_neverConnect.begin(), g_neverConnect.end(), ssid) != g_neverConnect.end())
            continue;
        wstring profile;
        if (g_locationBlocked) {
            // no network list available: try the saved profile directly
            profile = ssid;
        } else {
            auto it = std::find_if(g_avail.begin(), g_avail.end(),
                                   [&](const AvailNet& a) { return a.ssid == ssid; });
            if (it == g_avail.end()) continue;
            profile = it->profile.empty() ? ssid : it->profile;
        }
        ConnectProfile(profile, ssid, false);
        break; // one attempt per tick
    }
}

void MonitorTick() {
    if (!RefreshInterfaceGuid()) {
        SetTray(NetIcon::Disconnected, L"WiFi Reconnector (no Wi-Fi adapter)");
        return;
    }
    GUID guid = g_ifaceGuid;

    if (!g_pending.ssid.empty() && NowMs() > g_pending.deadline) {
        SetDlgItemTextW(g_hMain, IDC_STATUS,
            (L"Connection to \"" + g_pending.ssid + L"\" failed: timeout or wrong password.").c_str());
        g_failCooldown[g_pending.ssid] = NowMs() + 90000;
        g_pending.ssid.clear();
    }

    DWORD size = 0;
    WLAN_CONNECTION_ATTRIBUTES* ca = nullptr;
    DWORD r = WlanQueryInterface(g_wlan, &guid, wlan_intf_opcode_current_connection,
                                 nullptr, &size, reinterpret_cast<void**>(&ca), nullptr);
    bool connected = (r == ERROR_SUCCESS && ca && ca->isState == wlan_interface_state_connected);
    wstring curSsid;
    if (connected) {
        curSsid = SsidToString(ca->wlanAssociationAttributes.dot11Ssid);
    } else if (r == ERROR_ACCESS_DENIED && g_ifaceState == wlan_interface_state_connected) {
        // Location Services off: WlanQueryInterface is denied, but WlanEnumInterfaces
        // confirms the Wi-Fi adapter is connected.
        connected = true;
    }

    if (connected) {
        if (!g_pending.ssid.empty() && curSsid == g_pending.ssid) {
            // verified: make it permanent in the priority list
            g_neverConnect.erase(std::remove(g_neverConnect.begin(), g_neverConnect.end(), curSsid),
                                 g_neverConnect.end());
            SaveNever();
            AddToPriority(curSsid);
            g_pending.ssid.clear();
            SetDlgItemTextW(g_hMain, IDC_STATUS,
                (L"Connected to \"" + curSsid + L"\" - saved to the reconnect priority list.").c_str());
        }
        bool internet = InterfaceHasInternet(guid);
        g_attemptSsid.clear();
        if (!curSsid.empty()) g_failCooldown.erase(curSsid);
        if (internet) {
            g_noInternetSince = 0;
            wstring label = curSsid.empty() ? L"Wi-Fi" : curSsid;
            SetTray(NetIcon::Connected, L"WiFi Reconnector - Connected: " + label);
            if (!curSsid.empty() && curSsid != g_lastConnectedSsid) {
                Balloon(L"Connected to \"" + curSsid + L"\"");
                g_lastConnectedSsid = curSsid;
            }
        } else {
            wstring label = curSsid.empty() ? L"Wi-Fi" : curSsid;
            SetTray(NetIcon::Disconnected, L"WiFi Reconnector - Connected (no internet): " + label);
            ULONGLONG now = NowMs();
            if (!g_noInternetSince) {
                g_noInternetSince = now;
            } else if (now - g_noInternetSince > 45000) {
                // connected for 45s without internet: drop it and let the next
                // priority network take over
                WlanDisconnect(g_wlan, &guid, nullptr);
                if (!curSsid.empty()) g_failCooldown[curSsid] = now + 120000;
                g_noInternetSince = 0;
                g_lastConnectedSsid.clear();
            }
        }
        RebuildAvailList(guid, curSsid);
    } else {
        g_noInternetSince = 0;
        RebuildAvailList(guid, L"");
        SetTray(g_avail.empty() ? NetIcon::Disconnected : NetIcon::Available,
                g_avail.empty() ? L"WiFi Reconnector - no networks in range"
                                : L"WiFi Reconnector - not connected");
        AutoConnect(guid);
    }
    if (ca) WlanFreeMemory(ca);
}

// ---------------------------------------------------------------- commands
INT_PTR CALLBACK PasswordProc(HWND h, UINT m, WPARAM w, LPARAM l);
INT_PTR CALLBACK HiddenProc(HWND h, UINT m, WPARAM w, LPARAM l);

void DoConnectSelected() {
    int row = (int)ListView_GetNextItem(g_hAvail, -1, LVNI_SELECTED);
    if (row < 0) {
        SetDlgItemTextW(g_hMain, IDC_STATUS, L"Select a network in the list first.");
        return;
    }
    int idx = (int)LvGetItemData(g_hAvail, row);
    if (idx < 0 || idx >= (int)g_avail.size()) return;
    const AvailNet& n = g_avail[idx];

    if (!n.profile.empty()) {          // saved profile: connect right away
        ConnectProfile(n.profile, n.ssid, false);
        return;
    }
    if (n.auth == DOT11_AUTH_ALGO_80211_OPEN) {  // open network: no password needed
        wstring err;
        if (SetProfileXml(BuildProfileXml(n.ssid, L"", false, true), err)) {
            AddToPriority(n.ssid);
            ConnectProfile(n.ssid, n.ssid, false);
        } else {
            SetDlgItemTextW(g_hMain, IDC_STATUS, (L"Failed to save profile: " + err).c_str());
        }
        return;
    }
    // secured network without a saved profile: ask for the password
    g_pwdSsid = n.ssid;
    g_pwdResult.clear();
    if (DialogBoxW(g_hInst, MAKEINTRESOURCEW(IDD_PASSWORD), g_hMain, PasswordProc) == IDOK) {
        wstring err;
        bool saved = SetProfileXml(BuildProfileXml(n.ssid, g_pwdResult, false, false, n.auth), err);
        ClearSecret(g_pwdResult);
        if (saved) {
            AddToPriority(n.ssid);
            ConnectProfile(n.ssid, n.ssid, false);
        } else {
            SetDlgItemTextW(g_hMain, IDC_STATUS, (L"Failed to save profile: " + err).c_str());
        }
    }
}

void DoHiddenNetwork() {
    g_hidden = {};
    if (DialogBoxW(g_hInst, MAKEINTRESOURCEW(IDD_HIDDEN), g_hMain, HiddenProc) != IDOK) return;
    if (g_hidden.ssid.empty()) {
        SetDlgItemTextW(g_hMain, IDC_STATUS, L"SSID cannot be empty.");
        return;
    }
    wstring err;
    bool saved = SetProfileXml(BuildProfileXml(g_hidden.ssid, g_hidden.password, true, g_hidden.open), err);
    ClearSecret(g_hidden.password);
    if (!saved) {
        SetDlgItemTextW(g_hMain, IDC_STATUS, (L"Failed to save profile: " + err).c_str());
        return;
    }
    AddToPriority(g_hidden.ssid);
    ConnectProfile(g_hidden.ssid, g_hidden.ssid, true);
}

void DoRefresh() {
    if (g_wlan && g_haveIface) {
        DWORD r = WlanScan(g_wlan, &g_ifaceGuid, nullptr, nullptr, nullptr);
        if (r == ERROR_ACCESS_DENIED) g_locationBlocked = true;
    }
    MonitorTick();
    if (!g_locationBlocked)
        SetDlgItemTextW(g_hMain, IDC_STATUS, L"Refreshed.");
}

// ---------------------------------------------------------------- context menu
const AvailNet* SelectedAvail() {
    int row = (int)ListView_GetNextItem(g_hAvail, -1, LVNI_SELECTED);
    if (row < 0) return nullptr;
    int idx = (int)LvGetItemData(g_hAvail, row);
    if (idx < 0 || idx >= (int)g_avail.size()) return nullptr;
    return &g_avail[idx];
}

void CtxConnect(const AvailNet& n) {
    if (n.ssid.empty()) return;
    bool open = (n.auth == DOT11_AUTH_ALGO_80211_OPEN);
    if (!open) {
        g_pwdSsid = n.ssid;
        g_pwdResult.clear();
        if (DialogBoxW(g_hInst, MAKEINTRESOURCEW(IDD_PASSWORD), g_hMain, PasswordProc) != IDOK)
            return;
    }
    wstring err;
    bool saved = SetProfileXml(BuildProfileXml(n.ssid, open ? L"" : g_pwdResult, false, open, n.auth), err);
    ClearSecret(g_pwdResult);
    if (!saved) {
        SetDlgItemTextW(g_hMain, IDC_STATUS, (L"Failed to save profile: " + err).c_str());
        return;
    }
    if (ConnectProfile(n.ssid, n.ssid, false)) {
        g_pending.ssid = n.ssid;
        g_pending.deadline = NowMs() + 30000;
        SetDlgItemTextW(g_hMain, IDC_STATUS,
            (L"Testing connection to \"" + n.ssid + L"\" ...").c_str());
    }
}

void CtxNever() {
    const AvailNet* n = SelectedAvail();
    if (!n) return;
    if (std::find(g_neverConnect.begin(), g_neverConnect.end(), n->ssid) == g_neverConnect.end())
        g_neverConnect.push_back(n->ssid);
    SaveNever();
    auto it = std::find(g_priority.begin(), g_priority.end(), n->ssid);
    if (it != g_priority.end()) {
        g_priority.erase(it);
        SavePriority();
        RefreshPriorityColumn();
    }
    SetDlgItemTextW(g_hMain, IDC_STATUS,
        (L"\"" + n->ssid + L"\" will not be auto-connected.").c_str());
}

void CtxAllow() {
    const AvailNet* n = SelectedAvail();
    if (!n) return;
    g_neverConnect.erase(std::remove(g_neverConnect.begin(), g_neverConnect.end(), n->ssid),
                         g_neverConnect.end());
    SaveNever();
    AddToPriority(n->ssid);
    SetDlgItemTextW(g_hMain, IDC_STATUS,
        (L"\"" + n->ssid + L"\" allowed again and added to the priority list.").c_str());
}

void CtxAddPrio() {
    const AvailNet* n = SelectedAvail();
    if (!n) return;
    AddToPriority(n->ssid);
    int p = PriorityNumber(n->ssid);
    SetDlgItemTextW(g_hMain, IDC_STATUS,
        (L"\"" + n->ssid + L"\" added to auto-reconnect (priority " + std::to_wstring(p) +
         L"). Drag rows to reorder.").c_str());
}

void CtxRmPrio() {
    const AvailNet* n = SelectedAvail();
    if (!n) return;
    auto it = std::find(g_priority.begin(), g_priority.end(), n->ssid);
    if (it != g_priority.end()) {
        g_priority.erase(it);
        SavePriority();
        RefreshPriorityColumn();
    }
    SetDlgItemTextW(g_hMain, IDC_STATUS,
        (L"\"" + n->ssid + L"\" removed from auto-reconnect.").c_str());
}

void ShowAvailContextMenu(int row) {
    if (row < 0 || row >= (int)g_avail.size()) return;
    SelectRow(g_hAvail, row);
    const AvailNet& n = g_avail[row];
    bool isCurrent = !g_lastConnectedSsid.empty() && n.ssid == g_lastConnectedSsid;
    bool never = std::find(g_neverConnect.begin(), g_neverConnect.end(), n.ssid) !=
                 g_neverConnect.end();
    bool hasPrio = PriorityNumber(n.ssid) > 0;
    HMENU m = CreatePopupMenu();
    AppendMenuW(m, MF_STRING | (isCurrent ? MF_GRAYED : 0), IDC_CTX_CONNECT, L"Connect");
    if (hasPrio)
        AppendMenuW(m, MF_STRING, IDC_CTX_RMPRIO, L"Remove from priority");
    else
        AppendMenuW(m, MF_STRING, IDC_CTX_ADDPRIO, L"Add to auto-reconnect list");
    if (never)
        AppendMenuW(m, MF_STRING, IDC_CTX_ALLOW, L"Allow auto-connect again");
    else
        AppendMenuW(m, MF_STRING, IDC_CTX_NEVER, L"Never connect");
    POINT pt;
    GetCursorPos(&pt);
    SetForegroundWindow(g_hMain);
    TrackPopupMenu(m, TPM_RIGHTBUTTON, pt.x, pt.y, 0, g_hMain, nullptr);
    DestroyMenu(m);
    PostMessageW(g_hMain, WM_NULL, 0, 0);
}

// ---------------------------------------------------------------- dialogs
INT_PTR CALLBACK PasswordProc(HWND h, UINT m, WPARAM w, LPARAM) {
    switch (m) {
        case WM_INITDIALOG:
            SetDlgItemTextW(h, IDC_PROMPT,
                            (L"Enter the password for \"" + g_pwdSsid + L"\":").c_str());
            SetFocus(GetDlgItem(h, IDC_PWD));
            return FALSE;
        case WM_COMMAND:
            if (LOWORD(w) == IDOK) {
                wchar_t buf[256] = {};
                GetDlgItemTextW(h, IDC_PWD, buf, 256);
                g_pwdResult = buf;
                EndDialog(h, IDOK);
                return TRUE;
            }
            if (LOWORD(w) == IDCANCEL) { EndDialog(h, IDCANCEL); return TRUE; }
            break;
    }
    return FALSE;
}

INT_PTR CALLBACK HiddenProc(HWND h, UINT m, WPARAM w, LPARAM) {
    switch (m) {
        case WM_INITDIALOG: {
            HWND sec = GetDlgItem(h, IDC_H_SEC);
            SendMessageW(sec, CB_ADDSTRING, 0, (LPARAM)L"WPA2/WPA3-Personal (password)");
            SendMessageW(sec, CB_ADDSTRING, 0, (LPARAM)L"Open (no password)");
            SendMessageW(sec, CB_SETCURSEL, 0, 0);
            SetFocus(GetDlgItem(h, IDC_H_SSID));
            return FALSE;
        }
        case WM_COMMAND:
            switch (LOWORD(w)) {
                case IDC_H_SEC:
                    if (HIWORD(w) == CBN_SELCHANGE) {
                        bool open = SendDlgItemMessageW(h, IDC_H_SEC, CB_GETCURSEL, 0, 0) == 1;
                        EnableWindow(GetDlgItem(h, IDC_H_PWD), !open);
                        EnableWindow(GetDlgItem(h, IDC_H_PWDLABEL), !open);
                    }
                    return TRUE;
                case IDOK: {
                    wchar_t buf[256] = {};
                    GetDlgItemTextW(h, IDC_H_SSID, buf, 256);
                    g_hidden.ssid = buf;
                    while (!g_hidden.ssid.empty() &&
                           (g_hidden.ssid.front() == L' ' || g_hidden.ssid.back() == L' ')) {
                        if (g_hidden.ssid.front() == L' ') g_hidden.ssid.erase(g_hidden.ssid.begin());
                        if (!g_hidden.ssid.empty() && g_hidden.ssid.back() == L' ')
                            g_hidden.ssid.pop_back();
                    }
                    g_hidden.open = SendDlgItemMessageW(h, IDC_H_SEC, CB_GETCURSEL, 0, 0) == 1;
                    if (GetDlgItemTextW(h, IDC_H_PWD, buf, 256)) g_hidden.password = buf;
                    EndDialog(h, IDOK);
                    return TRUE;
                }
                case IDCANCEL:
                    EndDialog(h, IDCANCEL);
                    return TRUE;
            }
            break;
    }
    return FALSE;
}

// ---------------------------------------------------------------- main window
HWND MakeChild(HWND parent, LPCWSTR cls, LPCWSTR text, DWORD style, int x, int y, int w, int h,
               int id) {
    HWND c = CreateWindowExW(0, cls, text, WS_CHILD | WS_VISIBLE | style, x, y, w, h, parent,
                             reinterpret_cast<HMENU>(INT_PTR(id)), g_hInst, nullptr);
    SendMessageW(c, WM_SETFONT, (WPARAM)g_font, TRUE);
    return c;
}

void OnMainCreate(HWND h) {
    g_hMain = h;
    g_font = (HFONT)GetStockObject(DEFAULT_GUI_FONT);

    MakeChild(h, L"STATIC",
              L"Networks - right-click for actions, click Priority to edit, or drag to reorder (1 = highest):",
              SS_LEFT, 10, 10, 474, 14, -1);
    g_hAvail = MakeChild(h, L"SysListView32", nullptr,
                         LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS,
                         10, 26, 474, 210, IDC_AVAIL);
    ListView_SetExtendedListViewStyle(g_hAvail, LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES);
    AddColumn(g_hAvail, 0, L"SSID", 165);
    AddColumn(g_hAvail, 1, L"Signal", 50);
    AddColumn(g_hAvail, 2, L"Security", 115);
    AddColumn(g_hAvail, 3, L"Status", 70);
    AddColumn(g_hAvail, 4, L"Priority", 55);

    MakeChild(h, L"BUTTON", L"&Connect", BS_PUSHBUTTON, 10, 246, 90, 26, IDC_BTN_CONNECT);
    MakeChild(h, L"BUTTON", L"Connect &hidden...", BS_PUSHBUTTON, 108, 246, 130, 26, IDC_BTN_HIDDEN);
    MakeChild(h, L"BUTTON", L"&Refresh", BS_PUSHBUTTON, 246, 246, 90, 26, IDC_BTN_REFRESH);
    g_hStatus = MakeChild(h, L"STATIC", L"", SS_LEFT, 10, 280, 474, 28, IDC_STATUS);
    g_hBandwidth = MakeChild(h, L"STATIC", L"Wi-Fi Bandwidth:  --", SS_LEFT, 10, 310, 474, 16, IDC_BANDWIDTH);
    g_hBtnPerm = MakeChild(h, L"BUTTON", L"Enable &permissions for this program",
                           BS_PUSHBUTTON, 10, 334, 230, 26, IDC_BTN_PERMISSIONS);
    ShowWindow(g_hBtnPerm, SW_HIDE);
    g_permBtnShown = false;

    LoadPriority();
    LoadNever();
    EnsureWlan();
    RefreshInterfaceGuid();
    SyncPriorityWithProfiles();
    AddTrayIcon();
    SetTimer(h, IDT_MONITOR, 4000, nullptr);
    SetTimer(h, IDT_BANDWIDTH, 1000, nullptr);
    MonitorTick();
    UpdateBandwidth();
}

void CleanupAll() {
    FinishPrioEdit(false);
    KillTimer(g_hMain, IDT_MONITOR);
    KillTimer(g_hMain, IDT_BANDWIDTH);
    RemoveTrayIcon();
    DropWlan();
}

LRESULT CALLBACK MainWndProc(HWND h, UINT m, WPARAM w, LPARAM l) {
    if (m == g_taskbarCreated && g_taskbarCreated) {
        g_trayAdded = false;
        AddTrayIcon();
        SetTray(g_lastIcon, g_lastTooltip.empty() ? L"WiFi Reconnector" : g_lastTooltip);
        return 0;
    }
    switch (m) {
        case WM_CREATE:
            OnMainCreate(h);
            return 0;
        case WM_COMMAND:
            switch (LOWORD(w)) {
                case IDC_BTN_CONNECT: DoConnectSelected(); return 0;
                case IDC_BTN_HIDDEN: DoHiddenNetwork(); return 0;
                case IDC_BTN_REFRESH: DoRefresh(); return 0;
                case IDC_BTN_PERMISSIONS: OpenLocationSettings(); return 0;
                case IDM_TOGGLE: ToggleMain(); return 0;
                case IDM_REFRESH: DoRefresh(); return 0;
                case IDM_QUIT: DestroyWindow(h); return 0;
                case IDM_LOCATION: OpenLocationSettings(); return 0;
                case IDC_CTX_CONNECT: if (auto* n = SelectedAvail()) CtxConnect(*n); return 0;
                case IDC_CTX_NEVER: CtxNever(); return 0;
                case IDC_CTX_ALLOW: CtxAllow(); return 0;
                case IDC_CTX_ADDPRIO: CtxAddPrio(); return 0;
                case IDC_CTX_RMPRIO: CtxRmPrio(); return 0;
            }
            return 0;
        case WM_NOTIFY: {
            auto* nm = reinterpret_cast<NMHDR*>(l);
            if (nm->idFrom == IDC_AVAIL && nm->code == NM_CLICK) {
                auto* ia = reinterpret_cast<LPNMITEMACTIVATE>(l);
                if (ia->iItem >= 0 && ia->iSubItem == 4) {
                    BeginPrioEdit(ia->iItem);
                    return 0;
                }
            }
            if (nm->idFrom == IDC_AVAIL && nm->code == NM_DBLCLK) {
                auto* ia = reinterpret_cast<LPNMITEMACTIVATE>(l);
                if (ia->iItem >= 0 && ia->iSubItem == 4) {
                    BeginPrioEdit(ia->iItem);
                    return 0;
                }
                DoConnectSelected();
                return 0;
            }
            if (nm->idFrom == IDC_AVAIL && nm->code == NM_RCLICK) {
                FinishPrioEdit(true);
                int row = ((LPNMITEMACTIVATE)l)->iItem;
                if (row >= 0) ShowAvailContextMenu(row);
                return 0;
            }
            if (nm->idFrom == IDC_AVAIL && nm->code == LVN_BEGINSCROLL) {
                FinishPrioEdit(true);
                return 0;
            }
            if (nm->idFrom == IDC_AVAIL && nm->code == LVN_BEGINDRAG) {
                FinishPrioEdit(true);
                g_dragFrom = (int)((LPNMLISTVIEW)l)->iItem;
                SetCapture(h);
                return 0;
            }
            return 0;
        }
        case WM_MOUSEMOVE:
            if (g_dragFrom >= 0) SetCursor(LoadCursorW(nullptr, IDC_HAND));
            return 0;
        case WM_LBUTTONUP:
            if (g_dragFrom >= 0) {
                int from = g_dragFrom;
                g_dragFrom = -1;
                ReleaseCapture();
                POINT pt{GET_X_LPARAM(l), GET_Y_LPARAM(l)};
                MapWindowPoints(h, g_hAvail, &pt, 1);
                LVHITTESTINFO ht{};
                ht.pt = pt;
                int to = ListView_HitTest(g_hAvail, &ht);
                PrioDragDrop(from, to);
            }
            return 0;
        case WM_CAPTURECHANGED:
            g_dragFrom = -1;
            return 0;
        case WM_TIMER:
            if (w == IDT_BANDWIDTH) {
                UpdateBandwidth();
                return 0;
            }
            if (w == IDT_MONITOR) {
                if (!g_trayAdded) AddTrayIcon(); // retry until explorer accepts it
                if (!g_busy) {
                    g_busy = true;
                    MonitorTick();
                    g_busy = false;
                }
            }
            return 0;
        case WM_TRAYICON:
            if (w == TRAY_ID) {
                switch (l) {
                    case WM_LBUTTONDBLCLK:
                        ToggleMain();
                        break;
                    case WM_RBUTTONUP:
                        ShowTrayMenu(h);
                        break;
                    case NIN_BALLOONUSERCLICK:
                        ShowMain();
                        break;
                }
            }
            return 0;
        case WM_CLOSE:
            FinishPrioEdit(false);
            ShowWindow(h, SW_HIDE); // close hides to tray, keeps running
            if (g_trayAdded && !g_hideHintShown) {
                g_hideHintShown = true;
                Balloon(L"Still running in the tray. Right-click the icon to open or quit.");
            }
            return 0;
        case WM_DESTROY:
            CleanupAll();
            PostQuitMessage(0);
            return 0;
    }
    return DefWindowProcW(h, m, w, l);
}

} // namespace

// ---------------------------------------------------------------- entry
int WINAPI wWinMain(HINSTANCE hInst, HINSTANCE, PWSTR, int nCmdShow) {
    g_hInst = hInst;
    g_taskbarCreated = RegisterWindowMessageW(L"TaskbarCreated");

    bool comInit = SUCCEEDED(CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED));

    INITCOMMONCONTROLSEX icc{sizeof(icc), ICC_LISTVIEW_CLASSES | ICC_STANDARD_CLASSES};
    InitCommonControlsEx(&icc);

    Gdiplus::GdiplusStartupInput gdiInput;
    ULONG_PTR gdiToken = 0;
    bool gdiInit = (Gdiplus::GdiplusStartup(&gdiToken, &gdiInput, nullptr) == Gdiplus::Ok);

    int smallIcon = GetSystemMetrics(SM_CXSMICON);
    g_iconAvail = LoadPngIcon(IDR_PNG_AVAILABLE, smallIcon);
    g_iconConn = LoadPngIcon(IDR_PNG_CONNECTED, smallIcon);
    g_iconDisc = LoadPngIcon(IDR_PNG_DISCONNECTED, smallIcon);
    g_iconWin = LoadIconW(hInst, MAKEINTRESOURCEW(IDI_APP));
    if (!g_iconWin) g_iconWin = LoadPngIcon(IDR_PNG_CONNECTED, GetSystemMetrics(SM_CXICON));
    if (!g_iconWin) g_iconWin = LoadIconW(nullptr, IDI_APPLICATION);

    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = MainWndProc;
    wc.hInstance = hInst;
    wc.hIcon = g_iconWin;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
    wc.lpszClassName = L"WifiReconnectorMainWnd";
    if (!RegisterClassExW(&wc)) return 1;

    RECT rc{0, 0, 500, 334};
    AdjustWindowRect(&rc, WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX, FALSE);
    g_hMain = CreateWindowExW(0, wc.lpszClassName, L"WiFi Reconnector",
                              WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX,
                              CW_USEDEFAULT, CW_USEDEFAULT, rc.right - rc.left, rc.bottom - rc.top,
                              nullptr, nullptr, hInst, nullptr);
    if (!g_hMain) return 1;

    ShowWindow(g_hMain, nCmdShow);
    UpdateWindow(g_hMain);

    MSG msg;
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        if (!IsDialogMessageW(g_hMain, &msg)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }

    if (g_iconAvail) DestroyIcon(g_iconAvail);
    if (g_iconConn) DestroyIcon(g_iconConn);
    if (g_iconDisc) DestroyIcon(g_iconDisc);
    // g_iconWin may be a shared resource handle (LoadIcon): do not destroy it
    if (gdiInit) Gdiplus::GdiplusShutdown(gdiToken);
    if (comInit) CoUninitialize();
    return 0;
}
