// palletjack.cpp - one-shot BYOVD companion-loader emulator as a rundll32 DLL.
//
// Scope: authorized lab use on monitored Windows 10/11 virtual machines. The tool
// refuses to run unless it can confirm that it is executing inside a VM (see the
// guard section). There is deliberately no command-line switch that disables the
// guard. It never writes or loads a driver file, never opens a driver device,
// never sends an IOCTL and never touches another process. The only system-mutating
// mode is --apply (Stage only), which creates a kernel-type service whose binary
// path was just verified NOT to exist, asks the SCM to start it - the designed,
// documented outcome is a start refusal (ERROR_FILE_NOT_FOUND or
// ERROR_PATH_NOT_FOUND, "The service binary file could not be found") - and
// deletes the service again immediately. A refusal with any other error is
// reported as its own outcome, and an unexpected start is followed by a stop
// request before the delete.
//
// Design commitments (kept deliberately narrow):
//   mirror    the loader chain of the real BYOVD campaigns cited in kSources is
//             narrated step by step in the report: stage the vulnerable driver
//             file, create the kernel service, start it, open the device, use
//             the driver - every step with its cited source
//   inert     no driver file is ever written or loaded, no driver device is ever
//             opened, no IOCTL is ever sent, no process is ever opened
//   one-shot  one report is written, then the export returns; no loop, no
//             schedule, no persistence, no network
//   honest    no randomness anywhere; every action, simulated or executed, is in
//             the report with its outcome, and the tool says itself what it
//             never executed
//
// Build (x64, Windows SDK):  cl /nologo /EHsc /MT /O2 /W4 /LD palletjack.cpp /Fepalletjack.dll advapi32.lib
// Build (mingw-w64):         x86_64-w64-mingw32-g++ -std=c++17 -O2 -Wall -Wextra -shared -static -o palletjack.dll palletjack.cpp -ladvapi32
// (A 32-bit build decorates the CALLBACK exports as _Stage@16 and so on; add
// -Wl,--kill-at for mingw or a .def file for MSVC so rundll32 finds them.)
//
// Exports (the documented rundll32 contract, see kSources). Each export exists as
// an ANSI and a wide (…W) variant; rundll32 calls the wide one when it is present,
// so non-ASCII paths survive. The export ends the rundll32 process with the run's
// exit code, so %ERRORLEVEL% / $LASTEXITCODE carry the documented codes:
//   rundll32 palletjack.dll,Stage [--driver <name>] [--apply]
//   rundll32 palletjack.dll,Guard
//   rundll32 palletjack.dll,Catalog
//   rundll32 palletjack.dll,SelfCheck
//
// Output files: reports go to palletjack-report.json, while help, version and
// command-line errors go to palletjack-message.txt, so a mistyped option never
// overwrites the last real report. Both sit next to the DLL, or in %TEMP% when
// the DLL's directory is not writable; -o overrides both.
//
// Layers:
//   core  portable logic, no Windows headers; unit-tested natively on Linux with mocks
//   plat  Windows glue behind ten functions (palletjackProbeGuard,
//         palletjackHostInfo, palletjackUtcTimestamp, palletjackDllFile,
//         palletjackDllDirectory, palletjackTempDirectory, palletjackListServices,
//         palletjackDummyService, palletjackWriteBytes, palletjackOpenFile); the
//         CPUID part needs no headers and is executed for real by the test build
//
// Verified on Linux: portable core, command-line parsing, the rundll32 command-line
// tokenizer, the catalog, the narrated chain, the report documents, the guard
// decision (unit tests), CPUID probe. Compiled but never executed: the Windows
// API calls in the platform layer.

#include <algorithm>
#include <cctype>
#include <cwchar>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <utility>
#include <vector>

namespace tw {

constexpr int kSchema = 2;  // 2: drop_dir, out as a candidate list, apply stop step, exit code 6
constexpr const char* kTool = "palletjack";
constexpr const char* kVersion = "0.2.0";

// The two Win32 error values that make up the designed start refusal (winerror.h);
// the core needs them to classify the apply outcome.
constexpr unsigned long kErrFileNotFound = 2;
constexpr unsigned long kErrPathNotFound = 3;

// ---------------------------------------------------------------------------
// core: tiny JSON DOM + serializer (RFC 8259; output is always valid UTF-8)
// ---------------------------------------------------------------------------

struct Json {
    enum class T { Null, Bool, Num, Str, Arr, Obj };
    T t = T::Null;
    bool b = false;
    long long n = 0;
    std::string s;
    std::vector<Json> a;
    std::vector<std::pair<std::string, Json>> o;

    static Json null() { return Json(); }
    static Json boolean(bool v) { Json j; j.t = T::Bool; j.b = v; return j; }
    static Json num(long long v) { Json j; j.t = T::Num; j.n = v; return j; }
    static Json str(std::string v) { Json j; j.t = T::Str; j.s = std::move(v); return j; }
    static Json array() { Json j; j.t = T::Arr; return j; }
    static Json object() { Json j; j.t = T::Obj; return j; }

    void push(Json v) { a.push_back(std::move(v)); }                               // Arr only
    void set(std::string key, Json v) { o.emplace_back(std::move(key), std::move(v)); }  // Obj only
};

// Decodes one UTF-8 code point. Returns the byte count, or 0 when the sequence is
// malformed (overlong, surrogate, out of range, truncated).
static int utf8Decode(const unsigned char* p, size_t avail, unsigned& cp) {
    if (avail == 0) return 0;
    const unsigned char c = p[0];
    if (c < 0x80) { cp = c; return 1; }
    int len;
    unsigned v;
    if ((c & 0xE0) == 0xC0) { len = 2; v = c & 0x1Fu; }
    else if ((c & 0xF0) == 0xE0) { len = 3; v = c & 0x0Fu; }
    else if ((c & 0xF8) == 0xF0) { len = 4; v = c & 0x07u; }
    else return 0;
    if (avail < static_cast<size_t>(len)) return 0;
    for (int i = 1; i < len; ++i) {
        if ((p[i] & 0xC0) != 0x80) return 0;
        v = (v << 6) | (p[i] & 0x3Fu);
    }
    const unsigned mincp = len == 2 ? 0x80u : len == 3 ? 0x800u : 0x10000u;
    if (v < mincp || v > 0x10FFFFu || (v >= 0xD800u && v <= 0xDFFFu)) return 0;
    cp = v;
    return len;
}

// Appends s as a JSON string literal. Malformed UTF-8 bytes become U+FFFD escapes so
// the document stays parseable even when a third-party string is not clean.
static void appendJsonString(std::string& out, const std::string& s) {
    out.push_back('"');
    for (size_t i = 0; i < s.size();) {
        const unsigned char c = static_cast<unsigned char>(s[i]);
        if (c == '"') { out += "\\\""; ++i; continue; }
        if (c == '\\') { out += "\\\\"; ++i; continue; }
        if (c < 0x20) {
            char buf[8];
            switch (c) {
                case '\n': out += "\\n"; break;
                case '\t': out += "\\t"; break;
                case '\r': out += "\\r"; break;
                case '\b': out += "\\b"; break;
                case '\f': out += "\\f"; break;
                default:
                    std::snprintf(buf, sizeof buf, "\\u%04x", c);
                    out += buf;
            }
            ++i;
            continue;
        }
        if (c < 0x80) { out.push_back(static_cast<char>(c)); ++i; continue; }
        unsigned cp = 0;
        const int n = utf8Decode(reinterpret_cast<const unsigned char*>(s.data()) + i, s.size() - i, cp);
        if (n > 0) {
            out.append(s, i, static_cast<size_t>(n));
            i += static_cast<size_t>(n);
        } else {
            out += "\\ufffd";  // replacement character
            ++i;
        }
    }
    out.push_back('"');
}

static void serializeJson(const Json& j, bool pretty, int depth, std::string& out) {
    auto nl = [pretty](std::string& o, int d) {
        if (pretty) {
            o.push_back('\n');
            o.append(static_cast<size_t>(d) * 2, ' ');
        }
    };
    switch (j.t) {
        case Json::T::Null: out += "null"; break;
        case Json::T::Bool: out += j.b ? "true" : "false"; break;
        case Json::T::Num: {
            char buf[32];
            std::snprintf(buf, sizeof buf, "%lld", j.n);
            out += buf;
            break;
        }
        case Json::T::Str: appendJsonString(out, j.s); break;
        case Json::T::Arr:
            if (j.a.empty()) { out += "[]"; break; }
            out.push_back('[');
            for (size_t i = 0; i < j.a.size(); ++i) {
                if (i) out.push_back(',');
                nl(out, depth + 1);
                serializeJson(j.a[i], pretty, depth + 1, out);
            }
            nl(out, depth);
            out.push_back(']');
            break;
        case Json::T::Obj:
            if (j.o.empty()) { out += "{}"; break; }
            out.push_back('{');
            for (size_t i = 0; i < j.o.size(); ++i) {
                if (i) out.push_back(',');
                nl(out, depth + 1);
                appendJsonString(out, j.o[i].first);
                out.push_back(':');
                if (pretty) out.push_back(' ');
                serializeJson(j.o[i].second, pretty, depth + 1, out);
            }
            nl(out, depth);
            out.push_back('}');
            break;
    }
}

static std::string toJson(const Json& j, bool pretty) {
    std::string out;
    serializeJson(j, pretty, 0, out);
    return out;
}

// ---------------------------------------------------------------------------
// core: small string helpers (ASCII only)
// ---------------------------------------------------------------------------

static std::string asciiLower(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

static bool hasSubstring(const std::string& haystack, const char* needle) {
    return asciiLower(haystack).find(needle) != std::string::npos;
}

// True when `word` occurs in `text` with non-alphanumeric characters (or the ends of
// the string) on both sides, so "xen" matches "Xen" or "HVM Xen" but not "exencentric".
static bool hasWord(const std::string& haystack, const char* word) {
    const std::string text = asciiLower(haystack);
    const size_t wl = std::strlen(word);
    size_t pos = 0;
    while ((pos = text.find(word, pos)) != std::string::npos) {
        const bool leftOk = pos == 0 || !std::isalnum(static_cast<unsigned char>(text[pos - 1]));
        const size_t right = pos + wl;
        const bool rightOk = right >= text.size() || !std::isalnum(static_cast<unsigned char>(text[right]));
        if (leftOk && rightOk) return true;
        pos += (wl > 0 ? wl : 1);
    }
    return false;
}

static std::string trimRight(std::string s) {
    while (!s.empty() && (s.back() == ' ' || s.back() == '\0')) s.pop_back();
    return s;
}

// ---------------------------------------------------------------------------
// core: VM guard decision (fail closed)
// ---------------------------------------------------------------------------
//
// The platform layer fills GuardFacts; this pure function decides:
//   no hypervisor bit from CPUID                    -> NotVirtualized
//   hypervisor bit + guest-only CPUID vendor        -> Vm
//   hypervisor bit + VM identity in firmware/device -> Vm
//   hypervisor bit + nothing else                   -> Unconfirmed
//                                                      (typically a physical PC with Hyper-V, VBS,
//                                                      WSL2 or Windows Sandbox enabled)
// Both non-Vm verdicts make the tool exit before anything is staged or executed.

enum class GuardVerdict { Vm, NotVirtualized, Unconfirmed };

struct GuardFacts {
    bool cpuidOk = false;             // CPUID could be executed
    bool hypervisorBit = false;       // CPUID leaf 1, ECX bit 31
    std::string vendor;               // CPUID leaf 0x40000000 (EBX|ECX|EDX), trimmed; "" if unavailable
    std::vector<std::string> signals;  // VM identity strings found by the platform probes
};

// CPUID vendor strings that only a guest observes. "Microsoft Hv" is left out on
// purpose: a physical machine running Hyper-V as the root partition reports it too.
static const char* const kVmVendors[] = {
    "vmwarevmware", "vboxvboxvboxvbox", "kvmkvmkvm", "tcgtcgtcgtcg",
    "xenvmmxenvmm", "prl hyperv", "bhyve bhyve",
};

// Tokens that identify VM firmware in SMBIOS, ACPI, device or service strings.
static const char* const kVmSubstrings[] = {
    "vmware", "virtualbox", "innotek", "qemu", "hvm domu", "virtual machine", "hyper-v",
    "parallels", "bhyve", "amazon ec2", "google compute engine", "alibaba cloud",
    "vbox", "bochs", "xenvmm", "xenserver",
};
static const char* const kVmWords[] = {"xen", "kvm"};

static bool knownVmVendor(const std::string& vendor) {
    const std::string v = asciiLower(trimRight(vendor));
    for (const char* k : kVmVendors)
        if (v == k) return true;
    return false;
}

static bool looksVirtual(const std::string& text) {
    for (const char* k : kVmSubstrings)
        if (hasSubstring(text, k)) return true;
    for (const char* k : kVmWords)
        if (hasWord(text, k)) return true;
    return false;
}

static GuardVerdict classifyGuard(const GuardFacts& f) {
    if (!f.cpuidOk || !f.hypervisorBit) return GuardVerdict::NotVirtualized;
    if (knownVmVendor(f.vendor) || !f.signals.empty()) return GuardVerdict::Vm;
    return GuardVerdict::Unconfirmed;
}

// ---------------------------------------------------------------------------
// core: host description
// ---------------------------------------------------------------------------

struct HostInfo {
    std::string name;     // computer name
    std::string product;  // registry ProductName (e.g. "Windows 11 Pro")
    std::string release;  // DisplayVersion (e.g. "23H2") or ReleaseId
    std::string build;    // major.minor.build.UBR
    std::string arch;     // x64, x86, arm64
    bool elevated = false;
};

// ===========================================================================
// core: sources and the driver catalog
// ===========================================================================
//
// Every catalog field is either quoted from one of the opened sources below or
// empty. Empty means "not published in the cited source" - the report says so
// instead of inventing a value. Hashes are deliberately not carried: the cited
// LOLDrivers catalog is the hash source, and a file name is only a lead.

struct SourceRef {
    const char* title;
    const char* url;
};

// Pages that were opened and used while writing the tool. The 1-based array index
// is the "id"/"source" number used in the reports.
static const SourceRef kSources[] = {
    {"Trend Micro: AvosLocker ransomware variant abuses a driver file to disable anti-virus scans (May 2022)",
     "https://www.trendmicro.com/en/research/22/e/avoslocker-ransomware-variant-abuses-driver-file-to-disable-anti-Virus-scans-log4shell.html"},
    {"Sophos: Remove all the callbacks - BlackByte ransomware returns (October 2022)",
     "https://www.sophos.com/en-us/blog/blackbyte-ransomware-returns"},
    {"Sophos: Living off another land - ransomware borrows vulnerable driver to remove security software (February 2020)",
     "https://www.sophos.com/en-us/blog/living-off-another-land-ransomware-borrows-vulnerable-driver-to-remove-security-software"},
    {"Dell DSA-2021-088: insufficient access control vulnerability in the Dell dbutil driver",
     "https://www.dell.com/support/kbdoc/en-us/000186019/dsa-2021-088-dell-client-platform-security-update-for-an-insufficient-access-control-vulnerability-in-the-dell-dbutil-driver"},
    {"Trend Micro: how RansomHub ransomware uses EDRKillShifter to disable EDR (September 2024)",
     "https://www.trendmicro.com/es_es/research/24/i/how-ransomhub-ransomware-uses-edrkillshifter-to-disable-edr-and-.html"},
    {"Microsoft Learn: rundll32",
     "https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/rundll32"},
    {"Unprotect Project: System Binary Proxy Execution - rundll32",
     "https://unprotect.it/snippet/system-binary-proxy-execution-rundll32/240"},
    {"Microsoft Learn: Microsoft recommended driver block rules",
     "https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/microsoft-recommended-driver-block-rules"},
    {"LOLDrivers: Living Off The Land Drivers (catalog)",
     "https://github.com/magicsword-io/LOLDrivers"},
    {"Kaspersky Encyclopedia: Bring Your Own Vulnerable Driver (BYOVD)",
     "https://encyclopedia.kaspersky.com/glossary/bring-your-own-vulnerable-driver-byovd"},
    {"Microsoft Learn: CreateServiceW function (winsvc.h)",
     "https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-createservicew"},
    {"Microsoft Learn: StartServiceW function (winsvc.h)",
     "https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-startservicew"},
    {"Microsoft Learn: OpenSCManagerW function (winsvc.h)",
     "https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-openscmanagerw"},
    {"Microsoft Learn: EnumServicesStatusExW function (winsvc.h)",
     "https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-enumservicesstatusexw"},
    {"NVD: CVE-2022-26523 (aswArPot.sys; record verified through the NVD REST API)",
     "https://nvd.nist.gov/vuln/detail/CVE-2022-26523"},
};

struct CatalogEntry {
    const char* name;         // short key, unique ("gdrv")
    const char* file;         // driver file name as cited ("gdrv.sys")
    const char* vendor;       // signing vendor as cited
    const char* cve;          // "" when the cited source names none
    const char* serviceName;  // service name as published; "" = derived by palletjack
    const char* dropPath;     // full path of the dropped file as published; "" = not published
    const char* dropDir;      // only a folder is published (no file path); "" = none.
                              // At most one of dropPath and dropDir is set.
    const char* ioctl;        // published IOCTL code ("0x9988C094"); "" = not published
    const char* abuse;        // what the driver abuse did, one line, from the source
    int source;               // 1-based index into kSources
};

static const CatalogEntry kCatalog[] = {
    {"gdrv", "gdrv.sys", "GIGABYTE", "CVE-2018-19320", "", "C:\\WINDOWS\\TEMP\\GDRV.SYS", "", "",
     "arbitrary kernel read/write used to disable driver-signature enforcement and load an unsigned kernel "
     "driver, then to delete the files of listed security products and kill their processes",
     3},
    {"dbutil", "dbutil_2_3.sys", "Dell", "CVE-2021-21551", "DBUtil_2_3", "", "", "",
     "insufficient access control in the dbutil driver: escalation of privileges, denial of service or "
     "information disclosure from a local authenticated user",
     4},
    {"rtcore", "RTCore64.sys", "Micro-Star (MSI Afterburner 4.6.2.15658)", "CVE-2019-16098", "",
     "", "AppData\\Roaming", "",
     "arbitrary kernel memory read/write via DeviceIoControl, used to zero the kernel process, thread and "
     "image-load notify callbacks and to disable the Microsoft-Windows-Threat-Intelligence ETW provider",
     2},
    {"aswArPot", "aswArPot.sys", "Avast", "CVE-2022-26523", "aswSP_ArPot2", "C:\\windows\\aswArPot.sys", "",
     "0x9988C094",
     "DeviceIoControl 0x9988C094 with a process id terminates that process from the kernel, used against a "
     "hardcoded list of security products",
     1},
};

static size_t catalogCount() { return sizeof kCatalog / sizeof kCatalog[0]; }
static size_t sourceCount() { return sizeof kSources / sizeof kSources[0]; }

// Case-insensitive lookup by the catalog key. Returns null for "" and unknown names.
static const CatalogEntry* findEntry(const std::string& name) {
    if (name.empty()) return nullptr;
    const std::string key = asciiLower(name);
    for (const CatalogEntry& e : kCatalog)
        if (key == asciiLower(e.name)) return &e;
    return nullptr;
}

static const CatalogEntry& defaultEntry() { return kCatalog[0]; }

// The service name the emulation uses: the published name when the cited source
// has one, otherwise a derived one that names the tool ("palletjack-<file base>").
struct ServiceName {
    std::string name;
    bool cited = false;  // true = as published in the cited source
};

static ServiceName resolveServiceName(const CatalogEntry& e) {
    if (e.serviceName[0] != '\0') return {std::string(e.serviceName), true};
    std::string base = e.file;
    const size_t dot = base.rfind('.');
    if (dot != std::string::npos) base = base.substr(0, dot);
    return {"palletjack-" + base, false};
}

// ===========================================================================
// core: mode, options, the rundll32 command line, the usage text
// ===========================================================================

enum class Mode { Stage, Guard, Catalog, SelfCheck };

static const char* modeName(Mode m) {
    switch (m) {
        case Mode::Stage: return "stage";
        case Mode::Guard: return "guard";
        case Mode::Catalog: return "catalog";
        case Mode::SelfCheck: return "selfcheck";
    }
    return "?";
}

struct Options {
    std::string outputFile;  // "" = default report path; "-" = stdout
    bool pretty = false;
    std::string driverArg;   // raw --driver value (validated to a catalog key)
    bool apply = false;      // --apply (Stage only)
    bool showHelp = false;
    bool showVersion = false;
};

static const char* const kUsage =
    "usage: rundll32 palletjack.dll,<export> [options]\n"
    "\n"
    "palletjack is a one-shot BYOVD companion-loader emulator for authorized lab\n"
    "work on monitored Windows 10/11 virtual machines. It mirrors the dropped-file\n"
    "behaviour documented in real BYOVD campaigns: stage the vulnerable driver\n"
    "file, create the kernel-type service, start it, open the driver's device and\n"
    "hand it the abuse sequence - narrated step by step in a JSON report, with the\n"
    "cited source of every value. The staging actions are only simulated unless\n"
    "--apply is given; --apply creates a kernel-type service whose binary path was\n"
    "just verified not to exist, asks the SCM to start it (the designed outcome is\n"
    "a start refusal, ERROR_PATH_NOT_FOUND) and deletes the service again. No\n"
    "driver file is ever written or loaded, no driver device is ever opened, no\n"
    "IOCTL is ever sent, no process is ever touched.\n"
    "\n"
    "palletjack only runs inside a VM: the Stage and Guard exports exit before\n"
    "doing anything unless CPUID reports a hypervisor and the VM identity is\n"
    "confirmed. There is no switch that disables this check.\n"
    "\n"
    "exports (rundll32 palletjack.dll,<export>):\n"
    "  Stage       guard, service-manager telemetry, the narrated loader chain,\n"
    "              and with --apply the inert staging actions\n"
    "  Guard       the VM guard only\n"
    "  Catalog     the built-in driver catalog (static data, no guard)\n"
    "  SelfCheck   internal consistency checks (static logic, no guard)\n"
    "\n"
    "options:\n"
    "  -o, --out <file>    write the report (or message) to <file>; \"-\" writes to\n"
    "                      stdout, which under rundll32 only exists when it is\n"
    "                      redirected (rundll32 ... > r.json). Default:\n"
    "                      <dll dir>\\palletjack-report.json, or %TEMP% when the\n"
    "                      DLL's directory is not writable\n"
    "      --driver <name> select the catalog entry to emulate (a name from\n"
    "                      Catalog; default: the first entry)\n"
    "      --apply         execute the inert staging actions (Stage only)\n"
    "  -p, --pretty        pretty-print with 2-space indent (default: minified)\n"
    "  -h, --help          write this usage text to palletjack-message.txt (or -o)\n"
    "  -V, --version       write the version to palletjack-message.txt (or -o)\n"
    "\n"
    "Command-line errors also go to palletjack-message.txt, never to the report.\n"
    "\n"
    "exit codes (the rundll32 process exit code):\n"
    "  0 ok | 1 telemetry or report write failed | 2 not virtualized |\n"
    "  3 virtualization unconfirmed | 4 apply step failed |\n"
    "  5 service start unexpectedly succeeded |\n"
    "  6 start refused, but not because the binary file is missing | 64 bad command line\n";

// Splits the rundll32 argument string of an export: spaces and tabs separate,
// double quotes group (the quotes themselves are dropped, as rundll32 hands the
// raw line to the export). Empty quoted strings produce no token.
std::vector<std::string> tokenizeCommandLine(const char* line) {
    std::vector<std::string> out;
    if (!line) return out;
    std::string cur;
    bool any = false;
    bool inQuotes = false;
    for (const char* p = line; *p; ++p) {
        const char c = *p;
        if (c == '"') {
            inQuotes = !inQuotes;
            continue;
        }
        if (!inQuotes && (c == ' ' || c == '\t')) {
            if (any) {
                out.push_back(cur);
                cur.clear();
                any = false;
            }
            continue;
        }
        cur.push_back(c);
        any = true;
    }
    if (any) out.push_back(cur);
    return out;
}

// Returns 0, or 64 with `err` set. --help / --version are recorded in `o`.
static int parseArgs(Mode mode, const std::vector<std::string>& args, Options& o, std::string& err) {
    for (size_t i = 0; i < args.size(); ++i) {
        const std::string& a = args[i];
        const bool hasValue = i + 1 < args.size();
        if (a == "-h" || a == "--help") o.showHelp = true;
        else if (a == "-V" || a == "--version") o.showVersion = true;
        else if (a == "-p" || a == "--pretty") o.pretty = true;
        else if (a == "-o" || a == "--out") {
            if (!hasValue || args[i + 1].empty()) {
                err = "option " + a + " needs a value";
                return 64;
            }
            o.outputFile = args[++i];
        } else if (a == "--driver") {
            if (!hasValue || args[i + 1].empty()) {
                err = "option --driver needs a value";
                return 64;
            }
            o.driverArg = args[++i];
        } else if (a == "--apply") {
            o.apply = true;
        } else {
            err = a.size() > 1 && a[0] == '-' ? "unknown option '" + a + "'" : "unexpected argument '" + a + "'";
            return 64;
        }
    }
    if ((o.apply || !o.driverArg.empty()) && mode != Mode::Stage) {
        err = o.apply ? "option --apply needs the Stage export" : "option --driver needs the Stage export";
        return 64;
    }
    if (!o.driverArg.empty() && findEntry(o.driverArg) == nullptr) {
        err = "option --driver: no catalog entry named '" + o.driverArg + "' (see the Catalog export)";
        return 64;
    }
    return 0;
}

// ===========================================================================
// core: model - what the platform layer reports and does
// ===========================================================================

// Query-only SCM telemetry, collected once per Stage run.
struct ServiceFacts {
    bool ok = false;
    std::string err;                  // GetLastError text when !ok
    long long services = 0;           // entries of every type and state
    long long drivers = 0;            // SERVICE_DRIVER-typed entries
    long long running = 0;            // SERVICE_RUNNING entries
    std::vector<std::string> present;  // catalog service names that already exist
    std::vector<std::string> refused;  // catalog names whose existence could not be determined
};

// The plan for the apply-mode dummy service. The binary path is never taken from
// the operator and never taken from the cited campaigns: it is always the per-user
// temp directory plus "palletjack" plus the catalog file name, and the tool
// refuses to run when a file exists there.
struct DummyServicePlan {
    std::string serviceName;
    std::string binPath;
    std::string displayName;
    std::string description;
};

// What the apply steps actually did. The errors are raw GetLastError text; the
// classification of the outcome (exit code, result code) is core logic and is
// unit-tested natively.
struct ApplyOutcome {
    bool pathQueryOk = false;  // the staging-path check could be executed
    bool pathFree = false;    // no file exists at the staging path
    std::string pathError;     // when !pathQueryOk
    bool scmOpened = false;    // OpenSCManagerW(SC_MANAGER_ALL_ACCESS)
    std::string openError;     // when !scmOpened
    bool created = false;      // CreateServiceW returned a handle
    std::string createError;   // "" when created
    bool startOk = false;      // StartServiceW succeeded (unexpected: the file is absent)
    unsigned long startCode = 0;  // GetLastError value when !startOk
    std::string startError;    // "" when startOk
    bool stopAttempted = false;  // ControlService(SERVICE_CONTROL_STOP), only after an unexpected start
    bool stopOk = false;
    std::string stopError;     // "" when stopOk or not attempted
    bool deleteOk = false;     // DeleteService succeeded
    std::string deleteError;   // "" when deleteOk
};

// True when the start was refused for the designed reason: the binary is missing.
static bool designedRefusal(const ApplyOutcome& o) {
    return !o.startOk && (o.startCode == kErrFileNotFound || o.startCode == kErrPathNotFound);
}

struct ApplyVerdict {
    int rc = 0;
    const char* code = "OK_START_REFUSED";
    std::string message;
};

// Pure classification of what the apply steps did. Order matters: a service that
// may remain (delete failed) or a driver that may be loaded (start succeeded) is
// reported ahead of everything that happened after it.
static ApplyVerdict classifyApply(const ApplyOutcome& o, const std::string& binPath, const std::string& svc) {
    ApplyVerdict v;
    if (!o.pathQueryOk) {
        v.rc = 4;
        v.code = "STAGE_PATH_QUERY_FAILED";
        v.message = "checking the staging path '" + binPath + "' failed: " + o.pathError;
    } else if (!o.pathFree) {
        v.rc = 4;
        v.code = "STAGE_PATH_EXISTS";
        v.message = "refusing to create the service: a file already exists at the staging path '" + binPath +
                    "' - palletjack never writes a file there itself, so it was placed there deliberately; "
                    "remove it and run again";
    } else if (!o.scmOpened) {
        v.rc = 4;
        v.code = "SCM_OPEN_FAILED";
        v.message = "OpenSCManagerW(SC_MANAGER_ALL_ACCESS) failed: " + o.openError +
                    " (creating a kernel-type service needs an elevated process)";
    } else if (!o.created) {
        v.rc = 4;
        v.code = "APPLY_CREATE_FAILED";
        v.message = "CreateServiceW failed: " + o.createError +
                    " (creating a kernel-type service needs an elevated process)";
    } else if (o.startOk) {
        v.rc = 5;
        v.code = "START_UNEXPECTED";
        std::string stop = !o.stopAttempted ? "no stop was attempted"
                           : o.stopOk       ? "a stop request was accepted"
                                            : "the stop request failed (" + o.stopError +
                                                  "), so the driver stays loaded until reboot";
        v.message = "StartServiceW succeeded although '" + binPath +
                    "' was verified not to exist a moment earlier - a file was placed there in between; " + stop +
                    "; " + (o.deleteOk ? "the service was deleted" : "DeleteService failed: " + o.deleteError);
    } else if (!o.deleteOk) {
        v.rc = 4;
        v.code = "APPLY_DELETE_FAILED";
        v.message = "DeleteService failed: " + o.deleteError + " - the service '" + svc +
                    "' may remain and can be removed with sc.exe delete " + svc;
    } else if (!designedRefusal(o)) {
        v.rc = 6;
        v.code = "START_REFUSED_OTHER";
        v.message = "the SCM refused the start of '" + svc + "' with " + o.startError +
                    " rather than file/path not found, so something other than the missing binary stopped it "
                    "(code integrity or the driver block list, for example); the service was deleted again";
    } else {
        v.message = "created the inert service '" + svc + "' with binary path '" + binPath +
                    "'; the SCM refused the start as designed (" + o.startError + "); the service was deleted again";
    }
    return v;
}

// One narrated step of the cited loader chain. "performed" is always "never":
// the mirror is a narration; what palletjack itself did is in the actions array.
struct MirrorStep {
    int step = 0;
    const char* name = "";
    const char* api = "";
    std::string detail;
    int source = 0;  // 1-based index into kSources
};

static MirrorStep makeStep(int step, const char* name, const char* api, std::string detail, int source) {
    MirrorStep s;
    s.step = step;
    s.name = name;
    s.api = api;
    s.detail = std::move(detail);
    s.source = source;
    return s;
}

// The loader chain as the cited campaigns ran it, narrated for the report.
static std::vector<MirrorStep> buildMirror(const CatalogEntry& e) {
    const ServiceName sn = resolveServiceName(e);
    std::vector<MirrorStep> out;
    std::string dropDetail;
    if (e.dropPath[0] != '\0')
        dropDetail = std::string("the cited campaign dropped ") + e.file + " to " + e.dropPath;
    else if (e.dropDir[0] != '\0')
        dropDetail = std::string("the cited campaign dropped ") + e.file + " into the " + e.dropDir +
                     " folder (the cited source names the folder, not the full path)";
    else
        dropDetail = "no drop path is published in the cited source; a real loader writes the file from its "
                     "embedded resource";
    out.push_back(makeStep(1, "stage-driver", "drop the driver file (loader resource)", dropDetail, e.source));
    out.push_back(makeStep(2, "create-service", "CreateServiceW(SERVICE_KERNEL_DRIVER, SERVICE_DEMAND_START)",
        "kernel-type service '" + sn.name + "' (" +
            (sn.cited ? "service name as published in the cited source"
                      : "name derived by palletjack; the cited source publishes none") +
            ")" +
            (e.dropPath[0] != '\0' ? std::string(", binary path is the dropped file ('") + e.dropPath + "')" : ""),
        e.source));
    out.push_back(makeStep(3, "start-service", "StartServiceW(0, NULL)",
        "the service control manager loads the driver binary; palletjack only ever reaches this step with a "
        "binary path that was verified not to exist, so the SCM refuses the start",
        e.source));
    out.push_back(makeStep(4, "use-driver", "CreateFileW(\"\\\\.\\<device object>\") + DeviceIoControl",
        e.ioctl[0] != '\0'
            ? std::string("open the driver's device object and send the documented IOCTL ") + e.ioctl
            : std::string("open the driver's device object and send its documented IOCTLs"),
        e.source));
    out.push_back(makeStep(5, "kernel-abuse", "driver-specific",
        std::string(e.abuse) + "; palletjack never performs this", e.source));
    return out;
}

// What palletjack itself did, in order.
struct ActionRecord {
    int step = 0;
    std::string name;
    std::string api;
    std::string result;
    std::string detail;
};

static ActionRecord makeAction(int step, std::string name, std::string api, std::string result,
                               std::string detail) {
    ActionRecord a;
    a.step = step;
    a.name = std::move(name);
    a.api = std::move(api);
    a.result = std::move(result);
    a.detail = std::move(detail);
    return a;
}

// ---------------------------------------------------------------------------
// core: platform seams (PALLETJACK_MOCK: supplied by the test build)
// ---------------------------------------------------------------------------

void palletjackProbeGuard(GuardFacts& f);
HostInfo palletjackHostInfo();
std::string palletjackUtcTimestamp();
std::string palletjackDllFile();       // e.g. "palletjack.dll"
std::string palletjackDllDirectory();   // e.g. "C:\\lab"
std::string palletjackTempDirectory();  // e.g. "C:\\Users\\lab\\AppData\\Local\\Temp"
bool palletjackListServices(ServiceFacts& out);
void palletjackDummyService(const DummyServicePlan& plan, ApplyOutcome& out);
bool palletjackWriteBytes(FILE* f, const char* data, size_t len);  // false: unusable stream or write failed
FILE* palletjackOpenFile(const std::string& utf8Path, const char* mode);  // _wfopen on Windows

// ---------------------------------------------------------------------------
// core: report building blocks
// ---------------------------------------------------------------------------

static Json guardJson(const GuardFacts& f, bool vm) {
    Json g = Json::object();
    g.set("vm", Json::boolean(vm));
    g.set("hypervisor", Json::str(f.vendor));
    g.set("hypervisor_bit", Json::boolean(f.hypervisorBit));
    Json signals = Json::array();
    for (const std::string& s : f.signals) signals.push(Json::str(s));
    g.set("signals", std::move(signals));
    return g;
}

static Json hostJson(const HostInfo& h) {
    Json j = Json::object();
    j.set("name", Json::str(h.name));
    j.set("product", Json::str(h.product));
    j.set("release", Json::str(h.release));
    j.set("build", Json::str(h.build));
    j.set("arch", Json::str(h.arch));
    j.set("elevated", Json::boolean(h.elevated));
    return j;
}

static Json entryJson(const CatalogEntry& e) {
    const ServiceName sn = resolveServiceName(e);
    Json j = Json::object();
    j.set("name", Json::str(e.name));
    j.set("file", Json::str(e.file));
    j.set("vendor", Json::str(e.vendor));
    j.set("cve", Json::str(e.cve));
    j.set("service_name", Json::str(sn.name));
    j.set("service_name_source", Json::str(sn.cited ? "cited" : "derived"));
    j.set("drop_path", Json::str(e.dropPath));
    j.set("drop_dir", Json::str(e.dropDir));
    j.set("ioctl", Json::str(e.ioctl));
    j.set("abuse", Json::str(e.abuse));
    j.set("source", Json::num(e.source));
    return j;
}

static Json mirrorStepJson(const MirrorStep& s) {
    Json j = Json::object();
    j.set("step", Json::num(s.step));
    j.set("name", Json::str(s.name));
    j.set("api", Json::str(s.api));
    j.set("detail", Json::str(s.detail));
    j.set("performed", Json::str("never"));
    j.set("source", Json::num(s.source));
    return j;
}

static Json mirrorJson(const std::vector<MirrorStep>& steps) {
    Json a = Json::array();
    for (const MirrorStep& s : steps) a.push(mirrorStepJson(s));
    return a;
}

static Json actionJson(const ActionRecord& a) {
    Json j = Json::object();
    j.set("step", Json::num(a.step));
    j.set("name", Json::str(a.name));
    j.set("api", Json::str(a.api));
    j.set("result", Json::str(a.result));
    j.set("detail", Json::str(a.detail));
    return j;
}

static Json actionsJson(const std::vector<ActionRecord>& actions) {
    Json a = Json::array();
    for (const ActionRecord& r : actions) a.push(actionJson(r));
    return a;
}

// "out" lists the report paths in the order they are tried; the first one that can
// be written is used. A report cannot record its own write, so it lists them all.
static Json optionsJson(const Options& o, const std::string& driverName, const std::vector<std::string>& out) {
    Json j = Json::object();
    j.set("driver", Json::str(driverName));
    j.set("apply", Json::boolean(o.apply));
    j.set("pretty", Json::boolean(o.pretty));
    Json paths = Json::array();
    for (const std::string& p : out) paths.push(Json::str(p));
    j.set("out", std::move(paths));
    return j;
}

static Json telemetryJson(const ServiceFacts& f) {
    Json j = Json::object();
    j.set("api", Json::str("OpenSCManagerW(SC_MANAGER_ENUMERATE_SERVICE) + EnumServicesStatusExW("
                           "SC_ENUM_PROCESS_INFO, SERVICE_TYPE_ALL, SERVICE_STATE_ALL) + "
                           "OpenServiceW(SERVICE_QUERY_STATUS) per catalog entry"));
    j.set("services", Json::num(f.services));
    j.set("drivers", Json::num(f.drivers));
    j.set("running", Json::num(f.running));
    Json present = Json::array();
    for (const std::string& p : f.present) present.push(Json::str(p));
    j.set("catalog_service_present", std::move(present));
    Json refused = Json::array();
    for (const std::string& p : f.refused) refused.push(Json::str(p));
    j.set("catalog_service_refused", std::move(refused));
    return j;
}

static Json applyJson(const DummyServicePlan& plan, const ApplyOutcome& o) {
    Json j = Json::object();
    j.set("service", Json::str(plan.serviceName));
    j.set("display_name", Json::str(plan.displayName));
    j.set("description", Json::str(plan.description));
    j.set("bin_path", Json::str(plan.binPath));
    Json steps = Json::array();
    int n = 0;
    auto push = [&steps, &n](const char* name, bool ok, const std::string& error) {
        Json s = Json::object();
        s.set("step", Json::num(++n));
        s.set("name", Json::str(name));
        s.set("ok", Json::boolean(ok));
        s.set("error", Json::str(error));
        steps.push(std::move(s));
    };
    push("verify-stage-path", o.pathQueryOk && o.pathFree, o.pathError);
    if (o.pathQueryOk && o.pathFree) {
        push("open-scm", o.scmOpened, o.openError);
        if (o.scmOpened) push("create-service", o.created, o.createError);
        if (o.created) {
            // ok = the designed refusal (file or path not found); any other refusal is not ok
            push("start-service", designedRefusal(o), o.startOk ? "started unexpectedly" : o.startError);
            if (o.stopAttempted) push("stop-service", o.stopOk, o.stopError);
            push("delete-service", o.deleteOk, o.deleteError);
        }
    }
    j.set("steps", std::move(steps));
    return j;
}

static Json resultJson(int exitCode, const char* code, const std::string& message) {
    Json r = Json::object();
    r.set("exit_code", Json::num(exitCode));
    r.set("code", Json::str(code));
    r.set("message", Json::str(message));
    return r;
}

static Json sourcesJson() {
    Json a = Json::array();
    for (size_t i = 0; i < sourceCount(); ++i) {
        Json s = Json::object();
        s.set("id", Json::num(static_cast<long long>(i + 1)));
        s.set("title", Json::str(kSources[i].title));
        s.set("url", Json::str(kSources[i].url));
        a.push(std::move(s));
    }
    return a;
}

static Json envelopeStart(Mode mode) {
    Json j = Json::object();
    j.set("schema", Json::num(kSchema));
    j.set("tool", Json::str(kTool));
    j.set("version", Json::str(kVersion));
    j.set("generated", Json::str(palletjackUtcTimestamp()));
    j.set("mode", Json::str(modeName(mode)));
    j.set("dll", Json::str(palletjackDllFile()));
    return j;
}

// ---------------------------------------------------------------------------
// core: report writing
// ---------------------------------------------------------------------------

constexpr const char* kReportFile = "palletjack-report.json";
constexpr const char* kMessageFile = "palletjack-message.txt";

// The paths a document is written to, in the order they are tried. With -o that is
// the one path the operator gave ("-" is stdout). Otherwise: next to the DLL (the
// dropped-file convention), then the temp directory for a DLL that sits in a
// directory the process cannot write to.
static std::vector<std::string> outputCandidates(const Options& o, const char* fileName) {
    if (!o.outputFile.empty()) return {o.outputFile};
    std::vector<std::string> out;
    for (const std::string& dir : {palletjackDllDirectory(), palletjackTempDirectory()}) {
        if (dir.empty()) continue;
        const std::string p = dir + "\\" + fileName;
        if (std::find(out.begin(), out.end(), p) == out.end()) out.push_back(p);
    }
    if (out.empty()) out.push_back(fileName);
    return out;
}

static std::string joinPaths(const std::vector<std::string>& paths) {
    std::string s;
    for (const std::string& p : paths) s += (s.empty() ? "" : " | ") + p;
    return s;
}

static bool writeFile(const std::string& path, const std::string& text, std::string& err) {
    FILE* f = palletjackOpenFile(path, "wb");
    if (!f) {
        err = "cannot open '" + path + "'";
        return false;
    }
    const bool ok = std::fwrite(text.data(), 1, text.size(), f) == text.size();
    const bool closed = std::fclose(f) == 0;
    if (!ok || !closed) {
        err = "writing '" + path + "' failed";
        return false;
    }
    return true;
}

static bool writeTo(const std::vector<std::string>& candidates, const std::string& text, FILE* stdio,
                    std::string& err) {
    if (candidates.size() == 1 && candidates[0] == "-") {
        if (!stdio || !palletjackWriteBytes(stdio, text.data(), text.size())) {
            err = "stdout is not available or writing to it failed (rundll32 has no console; redirect it "
                  "or use -o <file>)";
            return false;
        }
        return true;
    }
    std::string errors;
    for (const std::string& path : candidates) {
        std::string e;
        if (writeFile(path, text, e)) return true;
        errors += (errors.empty() ? "" : "; ") + e;
    }
    err = errors;
    return false;
}

static bool writeReport(const Options& o, const std::string& text, FILE* stdio, std::string& err) {
    return writeTo(outputCandidates(o, kReportFile), text, stdio, err);
}

// Help, version and command-line errors: never the default report file.
static bool writeMessage(const Options& o, const std::string& text, FILE* stdio, std::string& err) {
    return writeTo(outputCandidates(o, kMessageFile), text, stdio, err);
}

// ===========================================================================
// core: self-checks (the SelfCheck export; static logic, no platform calls)
// ===========================================================================

struct CheckResult {
    std::string name;
    bool ok = true;
    std::string detail;
};

static void addCheck(std::vector<CheckResult>& out, const std::string& name, bool ok,
                     const std::string& detail) {
    CheckResult c;
    c.name = name;
    c.ok = ok;
    c.detail = detail;
    out.push_back(std::move(c));
}

// "CVE-2018-19320" shape, or empty for "not published in the cited source".
static bool cveLooksRight(const std::string& v) {
    if (v.empty()) return true;
    if (v.compare(0, 4, "CVE-") != 0) return false;
    if (v.size() < 13 || v.size() > 20) return false;
    for (size_t i = 4; i < 8; ++i)
        if (v[i] < '0' || v[i] > '9') return false;
    if (v[8] != '-') return false;
    const size_t digits = v.size() - 9;
    if (digits < 4 || digits > 7) return false;
    for (size_t i = 9; i < v.size(); ++i)
        if (v[i] < '0' || v[i] > '9') return false;
    return true;
}

// CreateServiceW: "The maximum string length is 256 characters" and "Forward-slash
// (/) and backslash (\) are not valid service name characters". A space breaks the
// sc.exe-style command line too, so it is rejected here as well.
static bool serviceNameLooksRight(const std::string& v) {
    if (v.empty()) return false;
    if (v.size() > 256) return false;
    for (char c : v)
        if (c == '/' || c == '\\' || c == ' ') return false;
    return true;
}

// "0x9988C094" shape (the one published IOCTL code in the catalog), or empty.
static bool ioctlLooksRight(const std::string& v) {
    if (v.empty()) return true;
    if (v.size() < 3 || v.compare(0, 2, "0x") != 0) return false;
    for (size_t i = 2; i < v.size(); ++i) {
        const char c = v[i];
        const bool hex = (c >= '0' && c <= '9') || (c >= 'A' && c <= 'F') || (c >= 'a' && c <= 'f');
        if (!hex) return false;
    }
    return true;
}

static void runSelfChecks(std::vector<CheckResult>& out) {
    // --- the catalog ---
    const size_t n = catalogCount();
    addCheck(out, "catalog is not empty", n > 0, std::to_string(n) + " entries");
    for (size_t i = 0; i < n; ++i) {
        const CatalogEntry& e = kCatalog[i];
        const std::string tag = std::string("entry ") + e.name + ": ";
        addCheck(out, tag + "name is not empty", e.name[0] != '\0', e.name);
        const std::string low = asciiLower(e.file);
        addCheck(out, tag + "file ends in .sys",
                 low.size() >= 4 && low.compare(low.size() - 4, 4, ".sys") == 0, e.file);
        addCheck(out, tag + "vendor is not empty", e.vendor[0] != '\0', e.vendor);
        addCheck(out, tag + "abuse summary is not empty", e.abuse[0] != '\0', "");
        addCheck(out, tag + "cve is empty or well formed", cveLooksRight(e.cve),
                 e.cve[0] != '\0' ? e.cve : "(not published)");
        addCheck(out, tag + "ioctl is empty or 0x-hex", ioctlLooksRight(e.ioctl),
                 e.ioctl[0] != '\0' ? e.ioctl : "(not published)");
        addCheck(out, tag + "source id is in range",
                 e.source >= 1 && static_cast<size_t>(e.source) <= sourceCount(),
                 std::to_string(e.source));
        const ServiceName sn = resolveServiceName(e);
        addCheck(out, tag + "service name is valid", serviceNameLooksRight(sn.name),
                 sn.name + (sn.cited ? " (cited)" : " (derived)"));
        addCheck(out, tag + "is found by name", findEntry(e.name) == &e, e.name);
        addCheck(out, tag + "resolves a cited name only when published",
                 sn.cited == (e.serviceName[0] != '\0'), sn.name);
    }
    for (size_t i = 0; i < n; ++i)
        for (size_t j = i + 1; j < n; ++j) {
            addCheck(out, "catalog names are unique", std::string(kCatalog[i].name) != kCatalog[j].name,
                     std::string(kCatalog[i].name) + " / " + kCatalog[j].name);
            addCheck(out, "catalog files are unique", std::string(kCatalog[i].file) != kCatalog[j].file,
                     std::string(kCatalog[i].file) + " / " + kCatalog[j].file);
            addCheck(out, "resolved service names are unique",
                     resolveServiceName(kCatalog[i]).name != resolveServiceName(kCatalog[j]).name,
                     resolveServiceName(kCatalog[i]).name + " / " + resolveServiceName(kCatalog[j]).name);
        }
    addCheck(out, "findEntry is case-insensitive", findEntry("GDRV") == &defaultEntry(),
             defaultEntry().name);
    addCheck(out, "findEntry rejects unknown names", findEntry("nobody") == nullptr, "nobody");
    addCheck(out, "findEntry rejects the empty name", findEntry("") == nullptr, "(empty)");
    addCheck(out, "the default entry is the first", &defaultEntry() == &kCatalog[0], defaultEntry().name);

    // --- the rundll32 command-line tokenizer ---
    addCheck(out, "tokenizer: null line is empty", tokenizeCommandLine(nullptr).empty(), "");
    addCheck(out, "tokenizer: empty line is empty", tokenizeCommandLine("").empty(), "");
    addCheck(out, "tokenizer: blank line is empty", tokenizeCommandLine("   ").empty(), "");
    addCheck(out, "tokenizer: one token", tokenizeCommandLine("a") == std::vector<std::string>{"a"}, "a");
    addCheck(out, "tokenizer: repeated separators",
             tokenizeCommandLine("a b  c") == std::vector<std::string>({"a", "b", "c"}), "a b  c");
    addCheck(out, "tokenizer: tabs separate too",
             tokenizeCommandLine("x\ty") == std::vector<std::string>({"x", "y"}), "x\\ty");
    addCheck(out, "tokenizer: quotes group",
             tokenizeCommandLine("\"a b\" c") == std::vector<std::string>({"a b", "c"}), "\"a b\" c");
    addCheck(out, "tokenizer: empty quotes make no token",
             tokenizeCommandLine("a \"\" b") == std::vector<std::string>({"a", "b"}), "a \"\" b");
    addCheck(out, "tokenizer: unterminated quote keeps the rest",
             tokenizeCommandLine("open \"q r") == std::vector<std::string>({"open", "q r"}), "open \"q r");
    addCheck(out, "tokenizer: a quoted path stays one token",
             tokenizeCommandLine("--out \"C:\\Program Files\\r.json\"") ==
                 std::vector<std::string>({"--out", "C:\\Program Files\\r.json"}),
             "quoted path");

    // --- option parsing ---
    {
        Options o;
        std::string err;
        addCheck(out, "parseArgs accepts no options", parseArgs(Mode::Stage, {}, o, err) == 0, "");
    }
    {
        Options o;
        std::string err;
        addCheck(out, "parseArgs reads -p", parseArgs(Mode::Stage, {"-p"}, o, err) == 0 && o.pretty, "-p");
    }
    {
        Options o;
        std::string err;
        addCheck(out, "parseArgs reads -o <file>",
                 parseArgs(Mode::Stage, {"-o", "x.json"}, o, err) == 0 && o.outputFile == "x.json", "x.json");
    }
    {
        Options o;
        std::string err;
        addCheck(out, "parseArgs reads --out -",
                 parseArgs(Mode::Stage, {"--out", "-"}, o, err) == 0 && o.outputFile == "-", "-");
    }
    {
        Options o;
        std::string err;
        addCheck(out, "parseArgs rejects -o without a value", parseArgs(Mode::Stage, {"-o"}, o, err) == 64,
                 "option -o needs a value");
    }
    {
        Options o;
        std::string err;
        addCheck(out, "parseArgs rejects an empty -o value",
                 parseArgs(Mode::Stage, {"-o", ""}, o, err) == 64, "empty value");
    }
    {
        Options o;
        std::string err;
        addCheck(out, "parseArgs reads --driver",
                 parseArgs(Mode::Stage, {"--driver", "gdrv"}, o, err) == 0 && o.driverArg == "gdrv", "gdrv");
    }
    {
        Options o;
        std::string err;
        addCheck(out, "parseArgs accepts --driver in any case",
                 parseArgs(Mode::Stage, {"--driver", "GDRV"}, o, err) == 0 && o.driverArg == "GDRV", "GDRV");
    }
    {
        Options o;
        std::string err;
        addCheck(out, "parseArgs rejects an unknown --driver",
                 parseArgs(Mode::Stage, {"--driver", "nobody"}, o, err) == 64, "nobody");
    }
    {
        Options o;
        std::string err;
        addCheck(out, "parseArgs reads --apply in Stage",
                 parseArgs(Mode::Stage, {"--apply"}, o, err) == 0 && o.apply, "--apply");
    }
    {
        Options o;
        std::string err;
        addCheck(out, "parseArgs rejects --apply outside Stage",
                 parseArgs(Mode::Guard, {"--apply"}, o, err) == 64, "needs the Stage export");
    }
    {
        Options o;
        std::string err;
        addCheck(out, "parseArgs rejects --driver outside Stage",
                 parseArgs(Mode::Catalog, {"--driver", "gdrv"}, o, err) == 64, "needs the Stage export");
    }
    {
        Options o;
        std::string err;
        addCheck(out, "parseArgs rejects unknown options",
                 parseArgs(Mode::Stage, {"--no-such"}, o, err) == 64, "unknown option");
    }
    {
        Options o;
        std::string err;
        addCheck(out, "parseArgs rejects stray arguments", parseArgs(Mode::Stage, {"stray"}, o, err) == 64,
                 "unexpected argument");
    }
    {
        Options o;
        std::string err;
        addCheck(out, "parseArgs reads -h", parseArgs(Mode::Stage, {"-h"}, o, err) == 0 && o.showHelp, "-h");
    }
    {
        Options o;
        std::string err;
        addCheck(out, "parseArgs reads -V", parseArgs(Mode::Stage, {"-V"}, o, err) == 0 && o.showVersion,
                 "-V");
    }

    // --- the JSON serializer ---
    {
        Json fx = Json::object();
        fx.set("a", Json::num(1));
        fx.set("b", Json::str("x\"y"));
        Json arr = Json::array();
        arr.push(Json::num(-2));
        fx.set("c", std::move(arr));
        addCheck(out, "json compact form",
                 toJson(fx, false) == "{\"a\":1,\"b\":\"x\\\"y\",\"c\":[-2]}", toJson(fx, false));
        addCheck(out, "json pretty form",
                 toJson(fx, true) == "{\n  \"a\": 1,\n  \"b\": \"x\\\"y\",\n  \"c\": [\n    -2\n  ]\n}",
                 "2-space indent");
        addCheck(out, "json escapes control characters",
                 toJson(Json::str("a\nb"), false) == "\"a\\nb\"", "\\n");
    }

    // --- the guard decision ---
    {
        GuardFacts g;
        g.cpuidOk = true;
        g.hypervisorBit = false;
        addCheck(out, "guard: no hypervisor bit is NotVirtualized",
                 classifyGuard(g) == GuardVerdict::NotVirtualized, "CPUID bit clear");
        g.hypervisorBit = true;
        g.vendor = "Microsoft Hv";
        addCheck(out, "guard: Hyper-V root partition is Unconfirmed",
                 classifyGuard(g) == GuardVerdict::Unconfirmed, "fails closed");
        g.vendor = "VMwareVMware";
        addCheck(out, "guard: guest-only CPUID vendor is Vm", classifyGuard(g) == GuardVerdict::Vm,
                 "VMwareVMware");
        g.vendor.clear();
        g.signals.push_back("smbios.SystemManufacturer=VMware, Inc.");
        addCheck(out, "guard: firmware identity alone confirms a Vm", classifyGuard(g) == GuardVerdict::Vm,
                 "SMBIOS signal");
    }

    // --- the narrated chain ---
    {
        const CatalogEntry& e = defaultEntry();
        const std::vector<MirrorStep> m = buildMirror(e);
        addCheck(out, "mirror: five steps", m.size() == 5, std::to_string(m.size()));
        addCheck(out, "mirror: step order",
                 m.size() == 5 && std::string(m[0].name) == "stage-driver" &&
                     std::string(m[1].name) == "create-service" &&
                     std::string(m[2].name) == "start-service" &&
                     std::string(m[3].name) == "use-driver" && std::string(m[4].name) == "kernel-abuse",
                 "stage, create, start, use, abuse");
        bool sources = m.size() == 5;
        for (const MirrorStep& s : m) sources = sources && s.source == e.source && s.source >= 1;
        addCheck(out, "mirror: every step cites the entry source", sources, std::to_string(e.source));
        bool apis = m.size() == 5;
        for (const MirrorStep& s : m) apis = apis && s.api[0] != '\0' && s.detail[0] != '\0';
        addCheck(out, "mirror: every step has an api and a detail", apis, "no empty step");
        const std::string a = toJson(mirrorJson(buildMirror(e)), false);
        const std::string b = toJson(mirrorJson(buildMirror(e)), false);
        addCheck(out, "mirror: deterministic", a == b, "two builds, one text");
        size_t hits = 0;
        for (size_t pos = a.find("\"performed\":\"never\""); pos != std::string::npos;
             pos = a.find("\"performed\":\"never\"", pos + 1))
            ++hits;
        addCheck(out, "mirror: every step says performed=never", hits == 5,
                 std::to_string(hits) + " of 5 steps");
    }

    // --- the drop fields: a path names the file, a folder is never called a path ---
    for (size_t i = 0; i < n; ++i) {
        const CatalogEntry& e = kCatalog[i];
        const std::string tag = std::string("entry ") + e.name + ": ";
        addCheck(out, tag + "at most one of drop_path and drop_dir",
                 e.dropPath[0] == '\0' || e.dropDir[0] == '\0', "");
        const std::string path = asciiLower(e.dropPath);
        const std::string file = "\\" + asciiLower(e.file);
        addCheck(out, tag + "drop_path is empty or ends in the file name",
                 path.empty() || (path.size() > file.size() &&
                                  path.compare(path.size() - file.size(), file.size(), file) == 0),
                 e.dropPath[0] != '\0' ? e.dropPath : "(not published)");
        if (e.dropDir[0] != '\0') {
            const std::vector<MirrorStep> m = buildMirror(e);
            addCheck(out, tag + "a drop folder is never narrated as the binary path",
                     m.size() == 5 && m[1].detail.find(e.dropDir) == std::string::npos, e.dropDir);
        }
    }

    // --- the apply classification ---
    {
        ApplyOutcome base;
        base.pathQueryOk = base.pathFree = base.scmOpened = base.created = base.deleteOk = true;
        const std::string bin = "C:\\t\\palletjack\\x.sys";
        struct Case {
            const char* name;
            ApplyOutcome o;
            int rc;
            const char* code;
        };
        std::vector<Case> cases;
        ApplyOutcome o = base;
        o.startCode = kErrFileNotFound;
        cases.push_back({"file not found is the designed refusal", o, 0, "OK_START_REFUSED"});
        o.startCode = kErrPathNotFound;
        cases.push_back({"path not found is the designed refusal", o, 0, "OK_START_REFUSED"});
        o.startCode = 1275;  // ERROR_DRIVER_BLOCKED
        cases.push_back({"another refusal is its own outcome", o, 6, "START_REFUSED_OTHER"});
        o = base;
        o.startOk = true;
        o.stopAttempted = true;
        cases.push_back({"an unexpected start is reported", o, 5, "START_UNEXPECTED"});
        o.deleteOk = false;
        cases.push_back({"an unexpected start outranks a failed delete", o, 5, "START_UNEXPECTED"});
        o = base;
        o.startCode = kErrPathNotFound;
        o.deleteOk = false;
        cases.push_back({"a failed delete outranks the refusal", o, 4, "APPLY_DELETE_FAILED"});
        o = base;
        o.pathFree = false;
        cases.push_back({"an existing staging file stops the run", o, 4, "STAGE_PATH_EXISTS"});
        o = base;
        o.created = false;
        cases.push_back({"a failed create is reported", o, 4, "APPLY_CREATE_FAILED"});
        for (const Case& c : cases) {
            const ApplyVerdict v = classifyApply(c.o, bin, "svc");
            addCheck(out, std::string("apply: ") + c.name, v.rc == c.rc && std::string(v.code) == c.code,
                     std::string(v.code) + " / " + std::to_string(v.rc));
        }
    }
}

// ===========================================================================
// core: the run - one mode, one report, one exit code
// ===========================================================================

// Exit codes: 0 ok, 1 telemetry or report write failed, 2 not virtualized,
// 3 virtualization unconfirmed, 4 apply step failed, 5 service start
// unexpectedly succeeded, 6 start refused for a reason other than the missing
// binary, 64 bad command line.
int palletjackRun(Mode mode, const std::vector<std::string>& args, FILE* stdio) {
    Options o;
    std::string err;
    const int argRc = parseArgs(mode, args, o, err);
    std::string writeErr;
    if (o.showHelp) {
        return writeMessage(o, kUsage, stdio, writeErr) ? 0 : 1;
    }
    if (argRc != 0 || o.showVersion) {
        if (argRc == 0) {
            return writeMessage(o, std::string(kTool) + " " + kVersion + "\n", stdio, writeErr) ? 0 : 1;
        }
        const std::string text =
            "palletjack: " + err + "\nrun 'rundll32 palletjack.dll,Stage --help' for usage\n";
        writeMessage(o, text, stdio, writeErr);
        return 64;  // the command line was bad whether or not the message could be written
    }

    if (mode == Mode::Catalog) {
        Json drivers = Json::array();
        for (size_t i = 0; i < catalogCount(); ++i) drivers.push(entryJson(kCatalog[i]));
        Json doc = envelopeStart(mode);
        doc.set("drivers", std::move(drivers));
        doc.set("result", resultJson(0, "OK",
                                     "the built-in driver catalog as static data; sample hashes live in the "
                                     "cited LOLDrivers catalog"));
        doc.set("sources", sourcesJson());
        return writeReport(o, toJson(doc, o.pretty) + "\n", stdio, writeErr) ? 0 : 1;
    }

    if (mode == Mode::SelfCheck) {
        std::vector<CheckResult> checks;
        runSelfChecks(checks);
        long long failed = 0;
        for (const CheckResult& c : checks)
            if (!c.ok) ++failed;
        Json arr = Json::array();
        for (const CheckResult& c : checks) {
            Json j = Json::object();
            j.set("name", Json::str(c.name));
            j.set("ok", Json::boolean(c.ok));
            j.set("detail", Json::str(c.detail));
            arr.push(std::move(j));
        }
        Json self = Json::object();
        self.set("passed", Json::num(static_cast<long long>(checks.size()) - failed));
        self.set("failed", Json::num(failed));
        self.set("checks", std::move(arr));
        const int rc = failed == 0 ? 0 : 1;
        Json doc = envelopeStart(mode);
        doc.set("selfcheck", std::move(self));
        doc.set("result", resultJson(rc, failed == 0 ? "SELFCHECK_OK" : "SELFCHECK_FAILED",
                                     failed == 0
                                         ? std::to_string(checks.size()) + " internal checks passed"
                                         : std::to_string(failed) + " of " +
                                               std::to_string(checks.size()) + " internal checks failed"));
        doc.set("sources", sourcesJson());
        return writeReport(o, toJson(doc, o.pretty) + "\n", stdio, writeErr) ? rc : 1;
    }

    // Stage and Guard: the guard decides first, and it fails closed.
    GuardFacts guard;
    palletjackProbeGuard(guard);
    const GuardVerdict verdict = classifyGuard(guard);
    if (verdict != GuardVerdict::Vm) {
        const bool notVm = verdict == GuardVerdict::NotVirtualized;
        const std::string code = notVm ? "NOT_VIRTUALIZED" : "VIRTUALIZATION_UNCONFIRMED";
        const std::string message = notVm
            ? "CPUID reports no hypervisor. palletjack is scoped to monitored Windows 10/11 VMs and does "
              "not run on a non-virtualized Windows install; nothing was staged, enumerated or executed."
            : "CPUID reports a hypervisor, but no VM identity was found in the SMBIOS, ACPI, PCI or service "
              "data (typical for a physical PC with Hyper-V, VBS, WSL2 or Windows Sandbox enabled, or for "
              "a VM that hides its identity). palletjack fails closed; nothing was staged, enumerated or "
              "executed.";
        Json doc = envelopeStart(mode);
        doc.set("guard", guardJson(guard, false));
        doc.set("result", resultJson(notVm ? 2 : 3, code.c_str(), message));
        doc.set("sources", sourcesJson());
        return writeReport(o, toJson(doc, o.pretty) + "\n", stdio, writeErr) ? (notVm ? 2 : 3) : 1;
    }

    if (mode == Mode::Guard) {
        Json doc = envelopeStart(mode);
        doc.set("guard", guardJson(guard, true));
        doc.set("host", hostJson(palletjackHostInfo()));
        doc.set("options", optionsJson(o, "", outputCandidates(o, kReportFile)));
        doc.set("result", resultJson(0, "OK",
                                     "the VM guard passed; the verdict and its evidence are in the guard "
                                     "section"));
        doc.set("sources", sourcesJson());
        return writeReport(o, toJson(doc, o.pretty) + "\n", stdio, writeErr) ? 0 : 1;
    }

    // Stage: telemetry first, then the mirror (and the inert apply, if asked for).
    std::vector<ActionRecord> actions;
    int actionStep = 1;
    actions.push_back(makeAction(actionStep++, "guard",
                                 "CPUID leaf 1 ECX bit 31 + CPUID leaf 0x40000000, SMBIOS/ACPI/PCI registry "
                                 "values, OpenSCManagerW(SC_MANAGER_CONNECT) + OpenServiceW(SERVICE_QUERY_STATUS) "
                                 "on known guest services",
                                 "vm", "verdict=Vm"));
    ServiceFacts facts;
    palletjackListServices(facts);
    actions.push_back(makeAction(actionStep++, "enumerate-services",
                                 "OpenSCManagerW(SC_MANAGER_ENUMERATE_SERVICE) + EnumServicesStatusExW("
                                 "SC_ENUM_PROCESS_INFO, SERVICE_TYPE_ALL, SERVICE_STATE_ALL) + "
                                 "OpenServiceW(SERVICE_QUERY_STATUS) per catalog entry",
                                 facts.ok ? "ok" : "failed",
                                 facts.ok ? std::to_string(facts.services) + " services, " +
                                               std::to_string(facts.drivers) + " driver-type, " +
                                               std::to_string(facts.running) + " running"
                                         : facts.err));
    if (!facts.ok) {
        Json doc = envelopeStart(mode);
        doc.set("guard", guardJson(guard, true));
        doc.set("actions", actionsJson(actions));
        doc.set("result", resultJson(1, "SCM_ENUM_FAILED",
                                     "enumerating the service control manager failed: " + facts.err));
        doc.set("sources", sourcesJson());
        writeReport(o, toJson(doc, o.pretty) + "\n", stdio, writeErr);
        return 1;
    }

    const CatalogEntry& entry = o.driverArg.empty() ? defaultEntry() : *findEntry(o.driverArg);
    const ServiceName sn = resolveServiceName(entry);
    const std::string tempDir = palletjackTempDirectory();
    // Never a relative or drive-root path: without a temp directory there is no staging path.
    const std::string binPath = tempDir.empty() ? std::string() : tempDir + "\\palletjack\\" + entry.file;
    const std::vector<MirrorStep> mirror = buildMirror(entry);
    const std::vector<std::string> reportPaths = outputCandidates(o, kReportFile);

    DummyServicePlan plan;
    plan.serviceName = sn.name;
    plan.binPath = binPath;
    plan.displayName = "palletjack inert staging service";
    plan.description = "created by palletjack --apply to exercise service-creation detections; its binary "
                       "file does not exist by design and the service is deleted again immediately";

    int rc = 0;
    std::string code = "OK";
    std::string message = "guard passed, service telemetry collected, the loader chain for '" +
                          std::string(entry.name) +
                          "' narrated; no staging action was executed (--apply absent)";
    Json applySection;
    bool haveApplySection = false;
    if (o.apply) {
        const bool nameInUse =
            std::find(facts.present.begin(), facts.present.end(), sn.name) != facts.present.end();
        actions.push_back(makeAction(actionStep++, "verify-service-name", "telemetry (catalog_service_present)",
                                     nameInUse ? "in-use" : "free", sn.name));
        if (nameInUse) {
            rc = 4;
            code = "SERVICE_NAME_IN_USE";
            message = "refusing to create the service: a service named '" + sn.name +
                      "' already exists on this machine (see telemetry.catalog_service_present); nothing was "
                      "created, started or deleted";
        } else if (binPath.empty()) {
            rc = 4;
            code = "STAGE_PATH_UNAVAILABLE";
            message = "refusing to create the service: the temp directory could not be determined, so there "
                      "is no staging path to verify; nothing was created, started or deleted";
        } else {
            ApplyOutcome outcome;
            palletjackDummyService(plan, outcome);
            actions.push_back(makeAction(actionStep++, "verify-stage-path", "GetFileAttributesW",
                                         outcome.pathQueryOk ? (outcome.pathFree ? "free" : "exists") : "failed",
                                         outcome.pathQueryOk && outcome.pathFree ? binPath : outcome.pathError));
            const ApplyVerdict verdict = classifyApply(outcome, binPath, sn.name);
            rc = verdict.rc;
            code = verdict.code;
            message = verdict.message;
            if (outcome.pathQueryOk && outcome.pathFree) {
                actions.push_back(makeAction(actionStep++, "create-service",
                                             "CreateServiceW(SERVICE_ALL_ACCESS, SERVICE_KERNEL_DRIVER, "
                                             "SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL)",
                                             outcome.created ? "created" : "failed",
                                             outcome.created ? "service '" + sn.name + "'"
                                                             : (outcome.scmOpened ? outcome.createError
                                                                                  : outcome.openError)));
            }
            if (outcome.created) {
                actions.push_back(makeAction(actionStep++, "start-service", "StartServiceW(0, NULL)",
                                             outcome.startOk          ? "started"
                                             : designedRefusal(outcome) ? "refused"
                                                                        : "refused-other",
                                             outcome.startOk ? "" : outcome.startError));
                if (outcome.stopAttempted)
                    actions.push_back(makeAction(actionStep++, "stop-service",
                                                 "ControlService(SERVICE_CONTROL_STOP)",
                                                 outcome.stopOk ? "stopped" : "failed", outcome.stopError));
                actions.push_back(makeAction(actionStep++, "delete-service", "DeleteService",
                                             outcome.deleteOk ? "deleted" : "failed",
                                             outcome.deleteOk ? "service '" + sn.name + "'" : outcome.deleteError));
            }
            applySection = applyJson(plan, outcome);
            haveApplySection = true;
        }
    }
    // A report cannot record the outcome of its own write: the step is "attempted",
    // and the report existing at one of the listed paths is the outcome.
    actions.push_back(makeAction(actionStep, "write-report", "_wfopen/fwrite", "attempted",
                                 "first writable of: " + joinPaths(reportPaths)));

    Json doc = envelopeStart(mode);
    doc.set("guard", guardJson(guard, true));
    doc.set("host", hostJson(palletjackHostInfo()));
    doc.set("options", optionsJson(o, entry.name, reportPaths));
    doc.set("driver", entryJson(entry));
    doc.set("mirror", mirrorJson(mirror));
    doc.set("actions", actionsJson(actions));
    doc.set("telemetry", telemetryJson(facts));
    if (haveApplySection) doc.set("apply", std::move(applySection));
    doc.set("result", resultJson(rc, code.c_str(), message));
    doc.set("sources", sourcesJson());
    if (!writeReport(o, toJson(doc, o.pretty) + "\n", stdio, writeErr)) return 1;
    return rc;
}

}  // namespace tw

// ===========================================================================
// PLATFORM LAYER, part 1: CPUID. Compiles with any x86 compiler and needs no
// headers. The test build runs this part natively and cross-checks it against
// the Linux kernel's own detection.
// ===========================================================================
#if defined(__i386__) || defined(__x86_64__)

#if defined(_MSC_VER)
#include <intrin.h>  // __cpuid
#endif

namespace tw {

// Raw CPUID, sub-leaf 0. The hypervisor leaves (0x40000000 and up) lie above the
// maximum basic leaf, so checked helpers such as __get_cpuid() would refuse them.
// The GNU form uses inline assembly directly: the __cpuid_count() wrapper in
// cpuid.h takes pointers in older GCC releases and references in newer ones.
static void cpuidQuery(unsigned leaf, unsigned out[4]) {
    out[0] = out[1] = out[2] = out[3] = 0;
#if defined(_MSC_VER)
    int r[4];
    __cpuid(r, static_cast<int>(leaf));
    out[0] = static_cast<unsigned>(r[0]);
    out[1] = static_cast<unsigned>(r[1]);
    out[2] = static_cast<unsigned>(r[2]);
    out[3] = static_cast<unsigned>(r[3]);
#else
    unsigned a = 0, b = 0, c = 0, d = 0;
    __asm__ __volatile__("cpuid" : "=a"(a), "=b"(b), "=c"(c), "=d"(d) : "0"(leaf), "2"(0u));
    out[0] = a;
    out[1] = b;
    out[2] = c;
    out[3] = d;
#endif
}

// Fills cpuidOk, hypervisorBit (leaf 1, ECX bit 31) and, when a hypervisor is
// present, the vendor string from leaf 0x40000000 (EBX, ECX, EDX, low byte first).
static void probeCpu(GuardFacts& f) {
    unsigned r[4];
    cpuidQuery(0, r);
    const unsigned maxBasic = r[0];
    cpuidQuery(1, r);
    f.cpuidOk = maxBasic >= 1;
    f.hypervisorBit = f.cpuidOk && ((r[2] >> 31) & 1u) != 0;
    if (!f.hypervisorBit) return;
    cpuidQuery(0x40000000, r);
    const unsigned maxHypervisorLeaf = r[0];
    if (maxHypervisorLeaf < 0x40000000u || maxHypervisorLeaf > 0x400000FFu) return;
    std::string v;
    for (int reg = 1; reg < 4; ++reg)
        for (int shift = 0; shift < 32; shift += 8) v.push_back(static_cast<char>((r[reg] >> shift) & 0xFFu));
    v.resize(std::strlen(v.c_str()));  // drop NUL padding
    f.vendor = trimRight(v);
}

}  // namespace tw

#endif  // __i386__ || __x86_64__

// ===========================================================================
// PLATFORM LAYER (Windows), part 2. Compiled only for a real Windows build.
// Uses documented APIs only: the registry and the service manager for the guard
// and the telemetry, the service manager for the inert apply mode, file system
// queries for paths. No network, no process opens, no driver device handles.
// ===========================================================================
#if defined(_WIN32) && !defined(PALLETJACK_MOCK)

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00  // Windows 10: RegGetValueW, TOKEN_ELEVATION
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <winsvc.h>
#include <fcntl.h>
#include <io.h>
#if defined(_MSC_VER)
#pragma comment(lib, "advapi32.lib")
#endif

namespace tw {

// ---- conversions ----------------------------------------------------------

static std::string wideToUtf8(const wchar_t* ws, int len = -1) {
    if (!ws || !*ws) return {};
    const int wlen = (len < 0) ? static_cast<int>(std::wcslen(ws)) : len;
    if (wlen <= 0) return {};
    const int need = WideCharToMultiByte(CP_UTF8, 0, ws, wlen, nullptr, 0, nullptr, nullptr);
    if (need <= 0) return {};
    std::string out(static_cast<size_t>(need), '\0');
    WideCharToMultiByte(CP_UTF8, 0, ws, wlen, &out[0], need, nullptr, nullptr);
    return out;
}

static std::wstring utf8ToWide(const std::string& s) {
    if (s.empty()) return {};
    const int need = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (need <= 0) return {};
    std::wstring out(static_cast<size_t>(need), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), &out[0], need);
    return out;
}

// SCM and file error values for error text, as numbers so the build does not
// depend on which ERROR_* macros a particular SDK defines (names and values per
// the cited Microsoft Learn pages; confirmed in the mingw-w64 headers the build
// compiles against):
//    2 ERROR_FILE_NOT_FOUND          3 ERROR_PATH_NOT_FOUND
//    5 ERROR_ACCESS_DENIED           6 ERROR_INVALID_HANDLE
//   87 ERROR_INVALID_PARAMETER     577 ERROR_INVALID_IMAGE_HASH
// 1052 ERROR_INVALID_SERVICE_CONTROL 1056 ERROR_SERVICE_ALREADY_RUNNING
// 1058 ERROR_SERVICE_DISABLED     1060 ERROR_SERVICE_DOES_NOT_EXIST
// 1061 ERROR_SERVICE_CANNOT_ACCEPT_CTRL 1062 ERROR_SERVICE_NOT_ACTIVE
// 1072 ERROR_SERVICE_MARKED_FOR_DELETE
// 1073 ERROR_SERVICE_EXISTS       1275 ERROR_DRIVER_BLOCKED
static std::string scmErrorText(unsigned long e) {
    const char* name = nullptr;
    switch (e) {
        case 2: name = "ERROR_FILE_NOT_FOUND"; break;
        case 3: name = "ERROR_PATH_NOT_FOUND"; break;  // StartServiceW: the service binary file could not be found
        case 5: name = "ERROR_ACCESS_DENIED"; break;
        case 6: name = "ERROR_INVALID_HANDLE"; break;
        case 87: name = "ERROR_INVALID_PARAMETER"; break;
        case 577: name = "ERROR_INVALID_IMAGE_HASH"; break;  // code integrity rejected the image
        case 1052: name = "ERROR_INVALID_SERVICE_CONTROL"; break;
        case 1056: name = "ERROR_SERVICE_ALREADY_RUNNING"; break;
        case 1058: name = "ERROR_SERVICE_DISABLED"; break;
        case 1060: name = "ERROR_SERVICE_DOES_NOT_EXIST"; break;
        case 1061: name = "ERROR_SERVICE_CANNOT_ACCEPT_CTRL"; break;
        case 1062: name = "ERROR_SERVICE_NOT_ACTIVE"; break;
        case 1072: name = "ERROR_SERVICE_MARKED_FOR_DELETE"; break;
        case 1073: name = "ERROR_SERVICE_EXISTS"; break;
        case 1275: name = "ERROR_DRIVER_BLOCKED"; break;  // the driver block list rejected the image
        default: break;
    }
    char buf[64];
    std::snprintf(buf, sizeof buf, "%lu", e);
    return name ? std::string(name) + " (" + buf + ")" : std::string("error ") + buf;
}

// ---- registry helpers (read-only) -----------------------------------------

static std::wstring regGetString(HKEY root, const wchar_t* sub, const wchar_t* value) {
    const DWORD flags = RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ;
    DWORD cb = 0;
    if (RegGetValueW(root, sub, value, flags, nullptr, nullptr, &cb) != ERROR_SUCCESS || cb < sizeof(wchar_t))
        return {};
    std::wstring out(cb / sizeof(wchar_t), L'\0');
    if (RegGetValueW(root, sub, value, flags, nullptr, &out[0], &cb) != ERROR_SUCCESS) return {};
    out.resize(cb / sizeof(wchar_t));
    while (!out.empty() && out.back() == L'\0') out.pop_back();
    return out;
}

static std::vector<std::wstring> regGetMultiSz(HKEY root, const wchar_t* sub, const wchar_t* value) {
    DWORD cb = 0;
    if (RegGetValueW(root, sub, value, RRF_RT_REG_MULTI_SZ, nullptr, nullptr, &cb) != ERROR_SUCCESS ||
        cb < 2 * sizeof(wchar_t))
        return {};
    std::wstring buf(cb / sizeof(wchar_t), L'\0');
    if (RegGetValueW(root, sub, value, RRF_RT_REG_MULTI_SZ, nullptr, &buf[0], &cb) != ERROR_SUCCESS) return {};
    std::vector<std::wstring> out;
    size_t i = 0;
    while (i < buf.size() && buf[i] != L'\0') {
        const size_t j = buf.find(L'\0', i);
        if (j == std::wstring::npos) {
            out.push_back(buf.substr(i));
            break;
        }
        out.push_back(buf.substr(i, j - i));
        i = j + 1;
    }
    return out;
}

static bool regGetDword(HKEY root, const wchar_t* sub, const wchar_t* value, unsigned long& out) {
    DWORD data = 0;
    DWORD cb = sizeof data;
    if (RegGetValueW(root, sub, value, RRF_RT_REG_DWORD, nullptr, &data, &cb) != ERROR_SUCCESS ||
        cb != sizeof data)
        return false;
    out = data;
    return true;
}

static std::vector<std::wstring> regEnumSubKeys(HKEY root, const wchar_t* sub) {
    std::vector<std::wstring> out;
    HKEY h = nullptr;
    if (RegOpenKeyExW(root, sub, 0, KEY_READ, &h) != ERROR_SUCCESS) return {};
    for (DWORD i = 0;; ++i) {
        wchar_t name[256];
        DWORD len = 256;
        const LONG rc = RegEnumKeyExW(h, i, name, &len, nullptr, nullptr, nullptr, nullptr);
        if (rc == ERROR_NO_MORE_ITEMS) break;
        if (rc == ERROR_SUCCESS) out.emplace_back(name, len);
        else if (rc != ERROR_MORE_DATA) break;  // an oversized name is skipped, anything else stops
    }
    RegCloseKey(h);
    return out;
}

// ---- guard probes ---------------------------------------------------------

// Keeps the guard evidence short: a VM with tools installed produces many hits.
static const size_t kMaxSignals = 24;

static void addSignal(GuardFacts& f, const std::string& signal) {
    if (f.signals.size() >= kMaxSignals) return;
    if (std::find(f.signals.begin(), f.signals.end(), signal) == f.signals.end()) f.signals.push_back(signal);
}

// Case-insensitive ASCII comparison of the start of `text` with `prefix`.
static bool startsWithAscii(const std::wstring& text, const wchar_t* prefix) {
    const size_t n = std::wcslen(prefix);
    if (text.size() < n) return false;
    for (size_t i = 0; i < n; ++i) {
        const wchar_t a = text[i], b = prefix[i];
        const auto lower = [](wchar_t c) { return c >= L'A' && c <= L'Z' ? static_cast<wchar_t>(c + 32) : c; };
        if (lower(a) != lower(b)) return false;
    }
    return true;
}

void palletjackProbeGuard(GuardFacts& f) {
#if defined(__i386__) || defined(__x86_64__)
    probeCpu(f);  // leaves the facts zeroed on other architectures, which fails closed
#endif
    if (knownVmVendor(f.vendor)) addSignal(f, "cpuid.vendor=" + f.vendor);

    // 1. SMBIOS strings, mirrored by the kernel at boot into this key.
    static const wchar_t* const kSmbiosKey = L"HARDWARE\\DESCRIPTION\\System\\BIOS";
    static const wchar_t* const kSmbiosValues[] = {
        L"BIOSVendor",        L"SystemManufacturer", L"SystemProductName", L"SystemFamily",
        L"SystemVersion",     L"BaseBoardManufacturer", L"BaseBoardProduct", L"BaseBoardVersion",
        L"ChassisManufacturer",
    };
    for (const wchar_t* name : kSmbiosValues) {
        const std::string value = wideToUtf8(regGetString(HKEY_LOCAL_MACHINE, kSmbiosKey, name).c_str());
        if (looksVirtual(value)) addSignal(f, "smbios." + wideToUtf8(name) + "=" + value);
    }
    for (const std::wstring& s : regGetMultiSz(HKEY_LOCAL_MACHINE, kSmbiosKey, L"BIOSVersion")) {
        const std::string value = wideToUtf8(s.c_str());
        if (looksVirtual(value)) addSignal(f, "smbios.BIOSVersion=" + value);
    }

    // 2. ACPI OEM table IDs (the subkey name is the OEM ID of that table).
    static const wchar_t* const kAcpiTables[] = {L"DSDT", L"RSDT"};
    for (const wchar_t* table : kAcpiTables) {
        const std::wstring path = std::wstring(L"HARDWARE\\ACPI\\") + table;
        for (const std::wstring& oem : regEnumSubKeys(HKEY_LOCAL_MACHINE, path.c_str())) {
            const std::string value = wideToUtf8(oem.c_str());
            if (looksVirtual(value)) addSignal(f, "acpi." + wideToUtf8(table) + "=" + value);
        }
    }

    // 3. PCI vendor IDs that belong to emulated devices: VMware 15AD, VirtualBox 80EE,
    //    VirtIO 1AF4, Parallels 1AB8.
    static const wchar_t* const kVmPciVendors[] = {L"VEN_15AD", L"VEN_80EE", L"VEN_1AF4", L"VEN_1AB8"};
    for (const std::wstring& dev : regEnumSubKeys(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Enum\\PCI")) {
        for (const wchar_t* ven : kVmPciVendors) {
            if (startsWithAscii(dev, ven)) {
                size_t fields = 0, cut = dev.size();
                for (size_t i = 0; i < dev.size() && fields < 3; ++i)
                    if (dev[i] == L'&' && ++fields == 3) cut = i;
                addSignal(f, "pci." + wideToUtf8(dev.substr(0, cut).c_str()));
                break;
            }
        }
    }

    // 4. Guest-integration services and drivers (existence only, nothing is started).
    static const wchar_t* const kGuestServices[] = {L"VBoxService", L"VBoxGuest", L"VMTools",
                                                    L"vmci",        L"vmhgfs",    L"QEMU-GA"};
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (scm) {
        for (const wchar_t* name : kGuestServices) {
            SC_HANDLE svc = OpenServiceW(scm, name, SERVICE_QUERY_STATUS);
            if (svc) {
                addSignal(f, "service." + wideToUtf8(name));
                CloseServiceHandle(svc);
            }
        }
        CloseServiceHandle(scm);
    }
    if (f.signals.size() > kMaxSignals) f.signals.resize(kMaxSignals);
}

// ---- host description -----------------------------------------------------

HostInfo palletjackHostInfo() {
    HostInfo h;
    wchar_t buf[256];
    DWORD n = 256;
    if (GetComputerNameExW(ComputerNameDnsHostname, buf, &n)) h.name = wideToUtf8(buf, static_cast<int>(n));

    static const wchar_t* const kCv = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion";
    h.product = wideToUtf8(regGetString(HKEY_LOCAL_MACHINE, kCv, L"ProductName").c_str());
    std::wstring release = regGetString(HKEY_LOCAL_MACHINE, kCv, L"DisplayVersion");
    if (release.empty()) release = regGetString(HKEY_LOCAL_MACHINE, kCv, L"ReleaseId");
    h.release = wideToUtf8(release.c_str());

    unsigned long major = 0, minor = 0, ubr = 0;
    regGetDword(HKEY_LOCAL_MACHINE, kCv, L"CurrentMajorVersionNumber", major);
    regGetDword(HKEY_LOCAL_MACHINE, kCv, L"CurrentMinorVersionNumber", minor);
    regGetDword(HKEY_LOCAL_MACHINE, kCv, L"UBR", ubr);
    const std::string build = wideToUtf8(regGetString(HKEY_LOCAL_MACHINE, kCv, L"CurrentBuildNumber").c_str());
    char b[96];
    std::snprintf(b, sizeof b, "%lu.%lu.%s.%lu", major, minor, build.c_str(), ubr);
    h.build = b;

    SYSTEM_INFO si;
    std::memset(&si, 0, sizeof si);
    GetNativeSystemInfo(&si);
    switch (si.wProcessorArchitecture) {
        case PROCESSOR_ARCHITECTURE_AMD64: h.arch = "x64"; break;
        case PROCESSOR_ARCHITECTURE_INTEL: h.arch = "x86"; break;
        case 12: h.arch = "arm64"; break;  // PROCESSOR_ARCHITECTURE_ARM64, missing from SDKs before Windows 10
        default: h.arch = "unknown"; break;
    }

    HANDLE token = nullptr;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        TOKEN_ELEVATION elev;
        std::memset(&elev, 0, sizeof elev);
        DWORD cb = 0;
        if (GetTokenInformation(token, TokenElevation, &elev, sizeof elev, &cb)) h.elevated = elev.TokenIsElevated != FALSE;
        CloseHandle(token);
    }
    return h;
}

std::string palletjackUtcTimestamp() {
    SYSTEMTIME t;
    GetSystemTime(&t);
    char buf[32];
    std::snprintf(buf, sizeof buf, "%04u-%02u-%02uT%02u:%02u:%02uZ", t.wYear, t.wMonth, t.wDay, t.wHour,
                  t.wMinute, t.wSecond);
    return buf;
}

// ---- module paths -----------------------------------------------------------

// The path of the module that contains `addr` (an address of a function in this
// DLL), without loading or unloading anything.
static std::wstring modulePathOf(const void* addr) {
    HMODULE m = nullptr;
    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                            static_cast<LPCWSTR>(addr), &m))
        return {};
    wchar_t buf[MAX_PATH];
    const DWORD n = GetModuleFileNameW(m, buf, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) return {};
    return std::wstring(buf, n);
}

std::string palletjackDllFile() {
    const std::wstring p = modulePathOf(reinterpret_cast<const void*>(&palletjackDllFile));
    if (p.empty()) return {};
    const size_t slash = p.find_last_of(L"\\/");
    const std::wstring leaf = slash == std::wstring::npos ? p : p.substr(slash + 1);
    return wideToUtf8(leaf.c_str());
}

std::string palletjackDllDirectory() {
    const std::wstring p = modulePathOf(reinterpret_cast<const void*>(&palletjackDllDirectory));
    if (p.empty()) return {};
    const size_t slash = p.find_last_of(L"\\/");
    if (slash == std::wstring::npos || slash == 0) return {};
    return wideToUtf8(p.substr(0, slash).c_str());
}

std::string palletjackTempDirectory() {
    wchar_t buf[MAX_PATH];
    const DWORD n = GetTempPathW(MAX_PATH, buf);  // returns a trailing backslash
    if (n == 0 || n > MAX_PATH) return {};
    std::wstring dir(buf, n);
    while (dir.size() > 3 && dir.back() == L'\\') dir.pop_back();  // "C:\" keeps its backslash
    return wideToUtf8(dir.c_str());
}

// ---- SCM telemetry (query-only) ---------------------------------------------

// One enumeration of every service (every type, every state) plus one existence
// probe per catalog service name. Nothing is opened, started or written.
bool palletjackListServices(ServiceFacts& out) {
    out = ServiceFacts();
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ENUMERATE_SERVICE | SC_MANAGER_CONNECT);
    if (!scm) {
        out.err = "OpenSCManagerW failed: " + scmErrorText(GetLastError());
        return false;
    }

    // pcbBytesNeeded is the space for the entries that did NOT fit, not the total, so
    // the buffer grows by that amount and the enumeration restarts from the top (one
    // consistent snapshot instead of resume-handle pages). The attempt cap only guards
    // against a database that keeps growing between calls.
    std::vector<unsigned char> buf(64 * 1024);
    for (int attempt = 0;; ++attempt) {
        DWORD needed = 0, returned = 0, resume = 0;
        const BOOL ok = EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_TYPE_ALL, SERVICE_STATE_ALL,
                                              buf.data(), static_cast<DWORD>(buf.size()), &needed, &returned,
                                              &resume, nullptr);
        if (ok) {
            const ENUM_SERVICE_STATUS_PROCESSW* list =
                reinterpret_cast<const ENUM_SERVICE_STATUS_PROCESSW*>(buf.data());
            for (DWORD i = 0; i < returned; ++i) {
                ++out.services;
                if ((list[i].ServiceStatusProcess.dwServiceType & SERVICE_DRIVER) != 0) ++out.drivers;
                if (list[i].ServiceStatusProcess.dwCurrentState == SERVICE_RUNNING) ++out.running;
            }
            break;
        }
        const DWORD e = GetLastError();
        if (e == ERROR_MORE_DATA && needed > 0 && attempt < 8) {
            buf.resize(buf.size() + needed + 4096);  // headroom for services added in between
            continue;
        }
        out.err = "EnumServicesStatusExW failed: " + scmErrorText(e);
        CloseServiceHandle(scm);
        return false;
    }

    for (size_t i = 0; i < catalogCount(); ++i) {
        const ServiceName sn = resolveServiceName(kCatalog[i]);
        SC_HANDLE svc = OpenServiceW(scm, utf8ToWide(sn.name).c_str(), SERVICE_QUERY_STATUS);
        if (svc) {
            out.present.push_back(sn.name);
            CloseServiceHandle(svc);
        } else if (GetLastError() != ERROR_SERVICE_DOES_NOT_EXIST) {
            out.refused.push_back(sn.name);  // existence could not be determined
        }
    }
    CloseServiceHandle(scm);
    out.ok = true;
    return true;
}

// ---- the inert apply mode ----------------------------------------------------

// CreateServiceW, StartServiceW, (ControlService STOP only after an unexpected
// start,) DeleteService - with a binary path that was just verified not to exist.
// The documented outcome of the start is a refusal (ERROR_FILE_NOT_FOUND or
// ERROR_PATH_NOT_FOUND, "The service binary file could not be found"), which is
// the whole point: the service-creation telemetry is real, and nothing can load.
// The raw start error is returned so the core can tell that refusal from others.
void palletjackDummyService(const DummyServicePlan& plan, ApplyOutcome& out) {
    out = ApplyOutcome();

    // 1. The staging path must be absent; this is what makes the mode inert. A file
    //    that appears here between this check and the start is the one way something
    //    could load; the report says so when that happens (START_UNEXPECTED).
    const std::wstring binW = utf8ToWide(plan.binPath);
    const DWORD attrs = GetFileAttributesW(binW.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES) {
        const DWORD e = GetLastError();
        if (e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND) {
            out.pathQueryOk = true;
            out.pathFree = true;
        } else {
            out.pathError = scmErrorText(e);
            return;
        }
    } else {
        out.pathQueryOk = true;
        out.pathFree = false;
        out.pathError = "a file exists at the staging path";
        return;
    }

    // 2. Open the SCM with the access mask the cited loaders use (AvosLocker ran
    //    `sc.exe create ... type= kernel`, which needs the same right).
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ALL_ACCESS);
    if (!scm) {
        out.openError = scmErrorText(GetLastError());
        return;
    }
    out.scmOpened = true;

    // 3. Create the kernel-type service. lpServiceStartName is NULL as the
    //    CreateServiceW documentation requires for driver services ("Specify NULL
    //    if the driver is to use a default object name created by the I/O system").
    SC_HANDLE svc = CreateServiceW(scm, utf8ToWide(plan.serviceName).c_str(),
                                    utf8ToWide(plan.displayName).c_str(), SERVICE_ALL_ACCESS, SERVICE_KERNEL_DRIVER,
                                    SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, binW.c_str(), nullptr, nullptr,
                                    nullptr, nullptr, nullptr);
    if (!svc) {
        out.createError = scmErrorText(GetLastError());
        CloseServiceHandle(scm);
        return;
    }
    out.created = true;

    // 4. Ask the SCM to start it. With no file at the binary path the documented
    //    outcome is the refusal that makes this mode inert.
    if (StartServiceW(svc, 0, nullptr)) {
        out.startOk = true;
    } else {
        out.startCode = GetLastError();
        out.startError = scmErrorText(out.startCode);
    }

    // 5. After an unexpected start, ask the driver to unload before the delete;
    //    deleting alone leaves a loaded driver in memory until reboot.
    if (out.startOk) {
        out.stopAttempted = true;
        SERVICE_STATUS status;
        std::memset(&status, 0, sizeof status);
        if (ControlService(svc, SERVICE_CONTROL_STOP, &status)) out.stopOk = true;
        else out.stopError = scmErrorText(GetLastError());
    }

    // 6. Always delete the service again, also after an unexpected start.
    if (DeleteService(svc)) out.deleteOk = true;
    else out.deleteError = scmErrorText(GetLastError());

    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
}

// ---- stdout ------------------------------------------------------------------

// Writes bytes to a stdio stream in binary mode, so the LF line endings of the
// report stay LF even in a text-mode console stdio inherited from the parent.
// rundll32 is a GUI-subsystem program: unless its stdout was redirected, the CRT's
// stdout has no OS handle and _fileno() returns a negative value. Passing that to
// _setmode() would invoke the CRT invalid-parameter handler, which terminates the
// process, so an unusable stream is reported as a failed write instead.
bool palletjackWriteBytes(FILE* f, const char* data, size_t len) {
    if (!f) return false;
    const int fd = _fileno(f);
    if (fd < 0) return false;
    const intptr_t os = _get_osfhandle(fd);
    if (os == -1 || os == -2) return false;  // -2: no console attached
    const int previous = _setmode(fd, _O_BINARY);
    const bool ok = std::fwrite(data, 1, len, f) == len && std::fflush(f) == 0;
    if (previous != -1) _setmode(fd, previous);
    return ok;
}

// Paths in the core are UTF-8; the narrow CRT fopen would read them in the ANSI code page.
FILE* palletjackOpenFile(const std::string& utf8Path, const char* mode) {
    const std::wstring p = utf8ToWide(utf8Path);
    if (p.empty()) return nullptr;
    std::wstring m;
    for (const char* c = mode; *c; ++c) m.push_back(static_cast<wchar_t>(static_cast<unsigned char>(*c)));
    return _wfopen(p.c_str(), m.c_str());
}

// rundll32 hands the ANSI export an ANSI-code-page line and the wide export a
// UTF-16 line; both become UTF-8 before the core sees them.
static std::string ansiToUtf8(const char* s) {
    if (!s || !*s) return {};
    const int need = MultiByteToWideChar(CP_ACP, 0, s, -1, nullptr, 0);
    if (need <= 1) return {};
    std::wstring w(static_cast<size_t>(need), L'\0');
    MultiByteToWideChar(CP_ACP, 0, s, -1, &w[0], need);
    return wideToUtf8(w.c_str());
}

// Runs one mode and ends the rundll32 process with its exit code; rundll32 itself
// ignores the export's return and would otherwise always exit with 0.
[[noreturn]] static void runExport(Mode mode, const std::string& utf8CmdLine) {
    const int rc = palletjackRun(mode, tokenizeCommandLine(utf8CmdLine.c_str()), stdout);
    std::fflush(nullptr);
    ExitProcess(static_cast<UINT>(rc));
}

}  // namespace tw

// The DLL entry point: no work happens here. Real loaders often do everything in
// DllMain; this one only disables thread notifications (and never runs work under
// the loader lock). The work starts when an export is called.
extern "C" BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) DisableThreadLibraryCalls(hinstDLL);
    return TRUE;
}

// The exports follow the documented rundll32 contract: the called function has the
// (HWND, HINSTANCE, LPSTR lpszCmdLine, int nCmdShow) signature and rundll32 hands
// it everything after the comma as lpszCmdLine, e.g.:
//   rundll32 palletjack.dll,Stage --driver aswArPot --apply --out C:\lab\r.json
// When an export named <name>W exists, rundll32 calls it instead with an LPWSTR.
// Each export ends the process with the run's exit code (see runExport).
#define PALLETJACK_EXPORT(NAME, MODE)                                                          \
    extern "C" __declspec(dllexport) void CALLBACK NAME(HWND, HINSTANCE, LPSTR cmdLine, int) { \
        tw::runExport(MODE, tw::ansiToUtf8(cmdLine));                                         \
    }                                                                                          \
    extern "C" __declspec(dllexport) void CALLBACK NAME##W(HWND, HINSTANCE, LPWSTR cmdLine, int) { \
        tw::runExport(MODE, tw::wideToUtf8(cmdLine));                                         \
    }

PALLETJACK_EXPORT(Stage, tw::Mode::Stage)
PALLETJACK_EXPORT(Guard, tw::Mode::Guard)
PALLETJACK_EXPORT(Catalog, tw::Mode::Catalog)
PALLETJACK_EXPORT(SelfCheck, tw::Mode::SelfCheck)

#undef PALLETJACK_EXPORT

#endif  // _WIN32 && !PALLETJACK_MOCK
