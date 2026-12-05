// Native Linux test build for palletjack: the real core, mock platform seams.
// Built by 'make test' (g++ -std=c++17 -Isrc tests/palletjack_test.cpp -o build/palletjack_test)
#define PALLETJACK_MOCK
#include "palletjack.cpp"

#include <fstream>
#include <map>
#include <set>
#include <sstream>
#include <sys/stat.h>

namespace tw {

GuardFacts g_guard;
ServiceFacts g_facts;
ApplyOutcome g_outcome;
std::string g_dllDir = "C:\\lab";
std::string g_tempDir = "C:\\Users\\lab\\AppData\\Local\\Temp";
std::set<std::string> g_unwritable;
int g_dummyCalls = 0;
DummyServicePlan g_lastPlan;
const std::string kRoot = "/tmp/pjtest/";

static std::string diskPath(const std::string& p) {
    std::string s = p;
    for (char& c : s)
        if (c == '\\' || c == ':' || c == '/') c = '_';
    return kRoot + s;
}

void palletjackProbeGuard(GuardFacts& f) { f = g_guard; }
HostInfo palletjackHostInfo() {
    HostInfo h;
    h.name = "lab-vm";
    h.arch = "x64";
    return h;
}
std::string palletjackUtcTimestamp() { return "2026-12-05T05:00:00Z"; }
std::string palletjackDllFile() { return "palletjack.dll"; }
std::string palletjackDllDirectory() { return g_dllDir; }
std::string palletjackTempDirectory() { return g_tempDir; }
bool palletjackListServices(ServiceFacts& out) {
    out = g_facts;
    return out.ok;
}
void palletjackDummyService(const DummyServicePlan& plan, ApplyOutcome& out) {
    ++g_dummyCalls;
    g_lastPlan = plan;
    out = g_outcome;
}
bool palletjackWriteBytes(FILE* f, const char* data, size_t len) {
    return f && std::fwrite(data, 1, len, f) == len && std::fflush(f) == 0;
}
FILE* palletjackOpenFile(const std::string& path, const char* mode) {
    if (g_unwritable.count(path)) return nullptr;
    return std::fopen(diskPath(path).c_str(), mode);
}

}  // namespace tw

using namespace tw;

static int g_fail = 0, g_pass = 0;
static void check(bool ok, const std::string& what) {
    if (ok) ++g_pass;
    else {
        ++g_fail;
        std::printf("FAIL: %s\n", what.c_str());
    }
}
static std::string slurp(const std::string& winPath) {
    std::ifstream f(diskPath(winPath), std::ios::binary);
    if (!f) return {};
    std::stringstream ss;
    ss << f.rdbuf();
    return ss.str();
}
static bool has(const std::string& s, const std::string& needle) { return s.find(needle) != std::string::npos; }

static const std::string kReport = "C:\\lab\\palletjack-report.json";
static const std::string kMessage = "C:\\lab\\palletjack-message.txt";

static void reset() {
    (void)std::system("rm -rf /tmp/pjtest && mkdir -p /tmp/pjtest");
    g_guard = GuardFacts();
    g_guard.cpuidOk = g_guard.hypervisorBit = true;
    g_guard.vendor = "VMwareVMware";
    g_facts = ServiceFacts();
    g_facts.ok = true;
    g_facts.services = 300;
    g_facts.drivers = 200;
    g_facts.running = 120;
    g_outcome = ApplyOutcome();
    g_outcome.pathQueryOk = g_outcome.pathFree = g_outcome.scmOpened = g_outcome.created = true;
    g_outcome.deleteOk = true;
    g_outcome.startCode = kErrPathNotFound;
    g_outcome.startError = "ERROR_PATH_NOT_FOUND (3)";
    g_dllDir = "C:\\lab";
    g_tempDir = "C:\\Users\\lab\\AppData\\Local\\Temp";
    g_unwritable.clear();
    g_dummyCalls = 0;
}

static int run(Mode m, std::vector<std::string> args, FILE* stdio = nullptr) { return palletjackRun(m, args, stdio); }

int main() {
    // SelfCheck: every internal check passes, and the report says so.
    reset();
    check(run(Mode::SelfCheck, {"-p"}) == 0, "selfcheck exit 0");
    {
        const std::string r = slurp(kReport);
        check(has(r, "\"failed\": 0"), "selfcheck failed=0");
        size_t pos = 0;
        while ((pos = r.find("\"ok\": false", pos)) != std::string::npos) {
            const size_t name = r.rfind("\"name\"", pos);
            std::printf("  failing check: %s\n", r.substr(name, pos - name).c_str());
            ++pos;
        }
        check(has(r, "apply: another refusal is its own outcome"), "selfcheck covers classification");
        check(has(r, "a drop folder is never narrated as the binary path"), "selfcheck covers drop folder");
    }

    // Catalog: schema 2, rtcore has drop_dir and no drop_path.
    reset();
    check(run(Mode::Catalog, {}) == 0, "catalog exit 0");
    {
        const std::string r = slurp(kReport);
        check(has(r, "\"schema\":2"), "schema 2");
        check(has(r, "\"drop_path\":\"\",\"drop_dir\":\"AppData\\\\Roaming\""), "rtcore drop_dir");
    }

    // Guard refusals.
    reset();
    g_guard.hypervisorBit = false;
    check(run(Mode::Stage, {"--apply"}) == 2, "not virtualized -> 2");
    check(g_dummyCalls == 0, "not virtualized: nothing applied");
    reset();
    g_guard.vendor = "Microsoft Hv";
    check(run(Mode::Stage, {"--apply"}) == 3, "unconfirmed -> 3");
    check(g_dummyCalls == 0, "unconfirmed: nothing applied");

    // Stage without --apply.
    reset();
    check(run(Mode::Stage, {}) == 0, "stage dry exit 0");
    {
        const std::string r = slurp(kReport);
        check(has(r, "\"result\":\"attempted\""), "write-report is attempted, not ok");
        check(has(r, "\"out\":[\"C:\\\\lab\\\\palletjack-report.json\",\"C:\\\\Users"), "out lists candidates");
        check(!has(r, "\"apply\":{"), "no apply section without --apply");
        check(g_dummyCalls == 0, "dry run applies nothing");
    }

    // --apply, designed refusal.
    reset();
    check(run(Mode::Stage, {"--apply"}) == 0, "designed refusal -> 0");
    {
        const std::string r = slurp(kReport);
        check(has(r, "OK_START_REFUSED"), "OK_START_REFUSED");
        check(has(r, "\"name\":\"start-service\",\"api\":\"StartServiceW(0, NULL)\",\"result\":\"refused\""),
              "start action refused");
        check(!has(r, "stop-service"), "no stop step after a refusal");
        check(g_lastPlan.binPath == "C:\\Users\\lab\\AppData\\Local\\Temp\\palletjack\\gdrv.sys", "bin path");
        check(g_lastPlan.serviceName == "palletjack-gdrv", "derived service name");
    }
    reset();
    g_outcome.startCode = kErrFileNotFound;
    check(run(Mode::Stage, {"--apply"}) == 0, "file-not-found refusal -> 0");

    // --apply, refused for another reason.
    reset();
    g_outcome.startCode = 1275;
    g_outcome.startError = "ERROR_DRIVER_BLOCKED (1275)";
    check(run(Mode::Stage, {"--apply"}) == 6, "other refusal -> 6");
    {
        const std::string r = slurp(kReport);
        check(has(r, "START_REFUSED_OTHER"), "START_REFUSED_OTHER");
        check(has(r, "\"result\":\"refused-other\""), "start action refused-other");
        check(has(r, "\"name\":\"start-service\",\"ok\":false"), "apply step start not ok");
    }

    // --apply, unexpected start: stop step reported.
    reset();
    g_outcome.startOk = true;
    g_outcome.startCode = 0;
    g_outcome.startError.clear();
    g_outcome.stopAttempted = true;
    g_outcome.stopOk = false;
    g_outcome.stopError = "ERROR_INVALID_SERVICE_CONTROL (1052)";
    check(run(Mode::Stage, {"--apply"}) == 5, "unexpected start -> 5");
    {
        const std::string r = slurp(kReport);
        check(has(r, "\"name\":\"stop-service\",\"api\":\"ControlService(SERVICE_CONTROL_STOP)\",\"result\":\"failed\""),
              "stop action recorded");
        check(has(r, "stays loaded until reboot"), "message says the driver stays loaded");
    }

    // --apply, service name already present: nothing is created.
    reset();
    g_facts.present.push_back("DBUtil_2_3");
    check(run(Mode::Stage, {"--apply", "--driver", "dbutil"}) == 4, "name in use -> 4");
    check(g_dummyCalls == 0, "name in use: dummy service not called");
    check(has(slurp(kReport), "SERVICE_NAME_IN_USE"), "SERVICE_NAME_IN_USE");

    // --apply without a temp directory: no relative or drive-root path.
    reset();
    g_tempDir.clear();
    check(run(Mode::Stage, {"--apply"}) == 4, "no temp dir -> 4");
    check(g_dummyCalls == 0, "no temp dir: dummy service not called");
    check(has(slurp(kReport), "STAGE_PATH_UNAVAILABLE"), "STAGE_PATH_UNAVAILABLE");

    // rtcore: the folder is narrated as a folder.
    reset();
    check(run(Mode::Stage, {"--driver", "rtcore"}) == 0, "rtcore dry run");
    {
        const std::string r = slurp(kReport);
        check(has(r, "into the AppData\\\\Roaming folder"), "rtcore drop narrated as folder");
        check(!has(r, "binary path is the dropped file"), "rtcore: no binary path claim");
    }

    // Command-line errors never touch the report.
    reset();
    check(run(Mode::Stage, {}) == 0, "seed report");
    const std::string before = slurp(kReport);
    check(run(Mode::Stage, {"--aply"}) == 64, "typo -> 64");
    check(slurp(kReport) == before, "typo left the report alone");
    check(has(slurp(kMessage), "unknown option '--aply'"), "typo message in message file");
    check(run(Mode::Stage, {"-h"}) == 0 && has(slurp(kMessage), "exit codes"), "help to message file");
    check(slurp(kReport) == before, "help left the report alone");

    // Unwritable DLL directory: falls back to the temp directory.
    reset();
    g_unwritable.insert(kReport);
    check(run(Mode::Catalog, {}) == 0, "fallback write ok");
    check(has(slurp("C:\\Users\\lab\\AppData\\Local\\Temp\\palletjack-report.json"), "\"mode\":\"catalog\""),
          "report landed in temp");
    reset();
    g_unwritable.insert(kReport);
    g_unwritable.insert("C:\\Users\\lab\\AppData\\Local\\Temp\\palletjack-report.json");
    check(run(Mode::Catalog, {}) == 1, "both unwritable -> 1");

    // -o is exclusive: no fallback when the operator named a path.
    reset();
    g_unwritable.insert("C:\\ro\\r.json");
    check(run(Mode::Catalog, {"-o", "C:\\ro\\r.json"}) == 1, "-o unwritable -> 1, no fallback");

    // stdout.
    reset();
    check(run(Mode::Catalog, {"-o", "-"}, nullptr) == 1, "-o - without stdout -> 1");
    {
        FILE* t = std::tmpfile();
        check(run(Mode::Catalog, {"-o", "-"}, t) == 0, "-o - with stdout -> 0");
        std::fseek(t, 0, SEEK_SET);
        char buf[64] = {0};
        check(std::fread(buf, 1, 20, t) == 20 && has(buf, "{\"schema\":2"), "stdout got the report");
        std::fclose(t);
    }

    // Enumeration failure.
    reset();
    g_facts.ok = false;
    g_facts.err = "OpenSCManagerW failed: ERROR_ACCESS_DENIED (5)";
    check(run(Mode::Stage, {"--apply"}) == 1, "scm enum failure -> 1");
    check(g_dummyCalls == 0, "scm enum failure: nothing applied");

    std::printf("palletjack: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
