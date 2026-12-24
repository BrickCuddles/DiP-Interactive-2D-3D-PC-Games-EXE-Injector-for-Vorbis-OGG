// DiP Interactive Ogg runtime probe
// Injected into a user-selected 32-bit/64-bit game process. It scans readable
// private/mapped memory for CRC-valid Ogg pages and saves contiguous Vorbis /
// Theora page runs. It does not patch game code or hook APIs.
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>
#include <set>
#include <sstream>
#include <iomanip>
#include <algorithm>

static HMODULE g_module = nullptr;
static std::wstring g_outputDir;
static std::wstring g_logPath;
static HANDLE g_stopEvent = nullptr;
static DWORD g_intervalMs = 1000;
static std::set<uint64_t> g_seen;
static CRITICAL_SECTION g_lock;
static bool g_lockReady = false;

static uint32_t ReadLE32(const BYTE* p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint32_t OggCRC(const BYTE* p, size_t n) {
    uint32_t crc = 0;
    for (size_t i = 0; i < n; ++i) {
        BYTE b = (i >= 22 && i < 26) ? 0 : p[i];
        crc ^= ((uint32_t)b << 24);
        for (int bit = 0; bit < 8; ++bit) {
            crc = (crc & 0x80000000u) ? ((crc << 1) ^ 0x04C11DB7u) : (crc << 1);
        }
    }
    return crc;
}

struct OggPageInfo {
    size_t length = 0;
    BYTE flags = 0;
    uint32_t serial = 0;
    uint32_t sequence = 0;
};

static bool ParseOggPage(const BYTE* p, size_t available, OggPageInfo& out) {
    if (available < 27 || std::memcmp(p, "OggS", 4) != 0 || p[4] != 0) return false;
    const BYTE segments = p[26];
    const size_t headerLength = 27u + (size_t)segments;
    if (available < headerLength) return false;
    size_t bodyLength = 0;
    for (BYTE i = 0; i < segments; ++i) bodyLength += p[27u + i];
    const size_t total = headerLength + bodyLength;
    if (total > available || total < 27) return false;
    const uint32_t expected = ReadLE32(p + 22);
    if (OggCRC(p, total) != expected) return false;
    out.length = total;
    out.flags = p[5];
    out.serial = ReadLE32(p + 14);
    out.sequence = ReadLE32(p + 18);
    return true;
}

static uint64_t Hash64(const BYTE* p, size_t n) {
    uint64_t h = 1469598103934665603ull;
    for (size_t i = 0; i < n; ++i) {
        h ^= p[i];
        h *= 1099511628211ull;
    }
    return h;
}

static bool HasBytes(const BYTE* p, size_t n, const BYTE* needle, size_t needleLen) {
    if (!needleLen || n < needleLen) return false;
    return std::search(p, p + n, needle, needle + needleLen) != p + n;
}

static std::string CodecName(const BYTE* p, size_t n) {
    static const BYTE vorbis[] = {1, 'v','o','r','b','i','s'};
    static const BYTE theora[] = {0x80, 't','h','e','o','r','a'};
    const bool v = HasBytes(p, n, vorbis, sizeof(vorbis));
    const bool t = HasBytes(p, n, theora, sizeof(theora));
    if (v && t) return "Vorbis+Theora";
    if (v) return "Vorbis";
    if (t) return "Theora";
    return "Ogg";
}

static bool IsTargetCodec(const BYTE* p, size_t n) {
    static const BYTE vorbis[] = {1, 'v','o','r','b','i','s'};
    static const BYTE theora[] = {0x80, 't','h','e','o','r','a'};
    return HasBytes(p, n, vorbis, sizeof(vorbis)) || HasBytes(p, n, theora, sizeof(theora));
}

static std::string WideToUtf8(const std::wstring& value) {
    if (value.empty()) return std::string();
    int needed = WideCharToMultiByte(CP_UTF8, 0, value.c_str(), (int)value.size(), nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return std::string();
    std::string out((size_t)needed, '\0');
    WideCharToMultiByte(CP_UTF8, 0, value.c_str(), (int)value.size(), &out[0], needed, nullptr, nullptr);
    return out;
}

static void LogLine(const std::wstring& line) {
    if (!g_lockReady) return;
    EnterCriticalSection(&g_lock);
    HANDLE h = CreateFileW(g_logPath.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h != INVALID_HANDLE_VALUE) {
        std::string s = WideToUtf8(line + L"\r\n");
        DWORD written = 0;
        if (!s.empty()) WriteFile(h, s.data(), (DWORD)s.size(), &written, nullptr);
        CloseHandle(h);
    }
    LeaveCriticalSection(&g_lock);
}

static bool MakeDirectories(const std::wstring& path) {
    if (path.empty()) return false;
    std::wstring current;
    size_t pos = 0;
    if (path.size() > 2 && path[1] == L':') {
        current = path.substr(0, 3);
        pos = 3;
    } else if (path.size() > 1 && path[0] == L'\\' && path[1] == L'\\') {
        size_t a = path.find(L'\\', 2);
        if (a == std::wstring::npos) return false;
        size_t b = path.find(L'\\', a + 1);
        if (b == std::wstring::npos) return false;
        current = path.substr(0, b + 1);
        pos = b + 1;
    }
    while (pos < path.size()) {
        size_t next = path.find(L'\\', pos);
        std::wstring part = path.substr(pos, next == std::wstring::npos ? std::wstring::npos : next - pos);
        if (!part.empty()) {
            if (!current.empty() && current.back() != L'\\') current += L'\\';
            current += part;
            if (!CreateDirectoryW(current.c_str(), nullptr) && GetLastError() != ERROR_ALREADY_EXISTS) return false;
        }
        if (next == std::wstring::npos) break;
        pos = next + 1;
    }
    return true;
}

static std::wstring DirName(const std::wstring& path) {
    size_t p = path.find_last_of(L"\\/");
    if (p == std::wstring::npos) return L".";
    return path.substr(0, p);
}

static void SaveCandidate(const BYTE* data, size_t length, size_t pageCount, bool eos, uint32_t firstSerial) {
    if (length < 27 || pageCount < 2 || !IsTargetCodec(data, length)) return;
    const uint64_t hash = Hash64(data, length);
    if (!g_seen.insert(hash).second) return;

    wchar_t fileName[160];
    swprintf_s(fileName, _countof(fileName), L"DiP_%lu_%08lX_%016llX%s.ogg",
               GetCurrentProcessId(), firstSerial, (unsigned long long)hash, eos ? L"" : L"_partial");
    std::wstring fullPath = g_outputDir + L"\\" + fileName;
    HANDLE h = CreateFileW(fullPath.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr,
                           CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return;
    size_t offset = 0;
    bool ok = true;
    while (offset < length) {
        DWORD chunk = (DWORD)std::min<size_t>(length - offset, 1u << 20);
        DWORD written = 0;
        if (!WriteFile(h, data + offset, chunk, &written, nullptr) || written != chunk) { ok = false; break; }
        offset += written;
    }
    CloseHandle(h);
    if (!ok) {
        DeleteFileW(fullPath.c_str());
        return;
    }
    std::wstringstream msg;
    msg << L"DUMP " << fileName << L" | codec=";
    const std::string codec = CodecName(data, length);
    msg << std::wstring(codec.begin(), codec.end()) << L" | bytes=" << length
        << L" | pages=" << pageCount << (eos ? L" | complete-page EOS found" : L" | PARTIAL: no EOS page in captured run");
    LogLine(msg.str());
}

static bool IsReadableProtection(DWORD protect) {
    if (protect & (PAGE_GUARD | PAGE_NOACCESS)) return false;
    DWORD p = protect & 0xFF;
    return p == PAGE_READONLY || p == PAGE_READWRITE || p == PAGE_WRITECOPY ||
           p == PAGE_EXECUTE_READ || p == PAGE_EXECUTE_READWRITE || p == PAGE_EXECUTE_WRITECOPY;
}

static void ScanBuffer(const BYTE* data, size_t size) {
    size_t pos = 0;
    while (pos + 27 <= size) {
        const BYTE* found = (const BYTE*)std::search(data + pos, data + size,
                                                     (const BYTE*)"OggS", (const BYTE*)"OggS" + 4);
        if (found == data + size) break;
        size_t start = (size_t)(found - data);
        OggPageInfo first;
        if (!ParseOggPage(data + start, size - start, first) || !(first.flags & 0x02)) {
            pos = start + 4;
            continue;
        }
        size_t end = start;
        size_t pages = 0;
        bool eos = false;
        uint32_t serial = first.serial;
        while (end + 27 <= size) {
            OggPageInfo page;
            if (!ParseOggPage(data + end, size - end, page)) break;
            if (pages == 0 && !(page.flags & 0x02)) break;
            end += page.length;
            ++pages;
            if (page.flags & 0x04) eos = true;
            if (end + 4 > size || std::memcmp(data + end, "OggS", 4) != 0) break;
        }
        if (pages >= 2 && end > start) {
            SaveCandidate(data + start, end - start, pages, eos, serial);
            pos = end;
        } else {
            pos = start + 4;
        }
    }
}

static void ScanPass() {
    SYSTEM_INFO si{};
    GetSystemInfo(&si);
    uintptr_t address = (uintptr_t)si.lpMinimumApplicationAddress;
    const uintptr_t maximum = (uintptr_t)si.lpMaximumApplicationAddress;
    uint64_t bytesScanned = 0;
    DWORD regionsScanned = 0;
    const SIZE_T MAX_REGION = 256ull * 1024ull * 1024ull;
    const SIZE_T CHUNK = 16ull * 1024ull * 1024ull;

    while (address < maximum) {
        MEMORY_BASIC_INFORMATION mbi{};
        SIZE_T q = VirtualQuery((LPCVOID)address, &mbi, sizeof(mbi));
        if (!q) break;
        uintptr_t base = (uintptr_t)mbi.BaseAddress;
        uintptr_t next = base + (uintptr_t)mbi.RegionSize;
        if (next <= address) break;

        if (mbi.State == MEM_COMMIT && IsReadableProtection(mbi.Protect) &&
            (mbi.Type == MEM_PRIVATE || mbi.Type == MEM_MAPPED)) {
            SIZE_T regionSize = mbi.RegionSize;
            if (regionSize <= MAX_REGION) {
                std::vector<BYTE> buffer;
                try { buffer.resize(regionSize); } catch (...) { buffer.clear(); }
                if (!buffer.empty()) {
                    SIZE_T read = 0;
                    if (ReadProcessMemory(GetCurrentProcess(), (LPCVOID)base, buffer.data(), regionSize, &read) && read >= 27) {
                        ScanBuffer(buffer.data(), read);
                        bytesScanned += read;
                        ++regionsScanned;
                    }
                }
            } else {
                // Large heaps are scanned in bounded blocks. Ogg streams larger than a block
                // may be reported as partial or missed if their pages cross a block boundary.
                for (SIZE_T off = 0; off < regionSize; off += CHUNK) {
                    SIZE_T amount = std::min<SIZE_T>(CHUNK, regionSize - off);
                    std::vector<BYTE> buffer;
                    try { buffer.resize(amount); } catch (...) { break; }
                    SIZE_T read = 0;
                    if (ReadProcessMemory(GetCurrentProcess(), (LPCVOID)(base + off), buffer.data(), amount, &read) && read >= 27) {
                        ScanBuffer(buffer.data(), read);
                        bytesScanned += read;
                    }
                }
                ++regionsScanned;
            }
        }
        address = next;
        if (g_stopEvent && WaitForSingleObject(g_stopEvent, 0) == WAIT_OBJECT_0) break;
    }
    std::wstringstream msg;
    msg << L"SCAN pass complete | regions=" << regionsScanned << L" | readable bytes=" << bytesScanned;
    LogLine(msg.str());
}

static DWORD WINAPI ProbeThread(LPVOID param) {
    g_module = (HMODULE)param;
    wchar_t modulePath[MAX_PATH * 4]{};
    GetModuleFileNameW(g_module, modulePath, _countof(modulePath));
    std::wstring moduleDir = DirName(modulePath);
    std::wstring iniPath = moduleDir + L"\\DiP_OggProbe.ini";

    wchar_t out[MAX_PATH * 8]{};
    GetPrivateProfileStringW(L"DiP", L"OutputDir", (moduleDir + L"\\DiP_Ogg_Dump").c_str(), out, _countof(out), iniPath.c_str());
    g_outputDir = out;
    g_intervalMs = GetPrivateProfileIntW(L"DiP", L"IntervalMs", 1000, iniPath.c_str());
    if (g_intervalMs < 250) g_intervalMs = 250;
    if (g_intervalMs > 10000) g_intervalMs = 10000;
    MakeDirectories(g_outputDir);

    wchar_t logName[96];
    swprintf_s(logName, _countof(logName), L"DiP_OggProbe_%lu.log", GetCurrentProcessId());
    g_logPath = g_outputDir + L"\\" + logName;
    InitializeCriticalSection(&g_lock);
    g_lockReady = true;

    wchar_t eventName[128];
    swprintf_s(eventName, _countof(eventName), L"Local\\DiPOggProbe_Stop_%lu", GetCurrentProcessId());
    g_stopEvent = OpenEventW(SYNCHRONIZE, FALSE, eventName);

    std::wstringstream start;
    start << L"START DiP Ogg Probe | PID=" << GetCurrentProcessId()
          << L" | interval=" << g_intervalMs << L"ms | output=" << g_outputDir;
    LogLine(start.str());
    LogLine(L"Only CRC-valid Ogg page runs containing Vorbis/Theora identification headers are exported.");

    while (true) {
        if (g_stopEvent && WaitForSingleObject(g_stopEvent, 0) == WAIT_OBJECT_0) break;
        const DWORD passStart = GetTickCount();
        ScanPass();
        const DWORD elapsed = GetTickCount() - passStart;
        const DWORD delay = (elapsed < g_intervalMs) ? (g_intervalMs - elapsed) : 0;
        if (g_stopEvent) {
            if (WaitForSingleObject(g_stopEvent, delay) == WAIT_OBJECT_0) break;
        } else if (delay) {
            Sleep(delay);
        }
    }
    LogLine(L"STOP probe thread signalled.");
    if (g_stopEvent) CloseHandle(g_stopEvent);
    g_stopEvent = nullptr;
    return 0;
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hModule);
        HANDLE thread = CreateThread(nullptr, 0, ProbeThread, hModule, 0, nullptr);
        if (thread) CloseHandle(thread);
    }
    return TRUE;
}
