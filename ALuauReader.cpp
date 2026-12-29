#define NOMINMAX
#include <Windows.h>
#include <TlHelp32.h>
#include <cstdint>
#include <iostream>
#include <algorithm>
#include <cstring>
#include <string>
#include <vector>

namespace anchor {
    constexpr uintptr_t ping_write = 0x4E34110;
    constexpr uintptr_t peer_walk = 0x4993600;
    constexpr uintptr_t getluasecurityflags = 0x2019370;
    constexpr uintptr_t namecall_check = 0x2109200;
    constexpr uintptr_t sc_vtable_ref = 0x2016880;
    constexpr uintptr_t dm_parent_func = 0x7CCFC0;
    constexpr uintptr_t peer_set_func = 0x7AE1F0;
    constexpr uintptr_t fake_dm = 0x940f410;
    constexpr uintptr_t real_dm = 0x1f8;
}

namespace off {
    uintptr_t global_state = 0;
    uintptr_t actor_state = 0;
    uintptr_t l_global = 0;
    uintptr_t registry_free = 0;
    uintptr_t script_context_vtable = 0;
    uintptr_t fake_dm = 0;
    uintptr_t real_dm = 0;
    uintptr_t dm_parent = 0;
    uintptr_t peer_lock = 0;
    uintptr_t peer_head = 0;
    uintptr_t peer_size = 0;
    uintptr_t peer_node_key = 0;
    uintptr_t namecall_flag = 0;
    uint64_t peer_node_limit = 64;
    std::vector<uintptr_t> dw_acc;
}

static HANDLE hProc = nullptr;
static uintptr_t baseAddr = 0;

template<typename T>
static bool read_mem(uintptr_t addr, T& out) {	
    SIZE_T n = 0;
    return ReadProcessMemory(hProc, (LPCVOID)addr, &out, sizeof(T), &n) && n == sizeof(T);
}

static bool read_code(uintptr_t rva, std::vector<uint8_t>& buf, size_t size) {
    SIZE_T n = 0;
    buf.resize(size);
    return ReadProcessMemory(hProc, (LPCVOID)(baseAddr + rva), buf.data(), size, &n) && n == size;
}

static int32_t ld32(const std::vector<uint8_t>& b, size_t p) {
    int32_t v = 0;
    std::memcpy(&v, b.data() + p, 4);
    return v;
}

static uint32_t lu32(const std::vector<uint8_t>& b, size_t p) {
    uint32_t v = 0;
    std::memcpy(&v, b.data() + p, 4);
    return v;
}

static bool contains(const std::vector<uint8_t>& b, const uint8_t* p, size_t n) {
    if (b.size() < n) return false;
    return std::search(b.begin(), b.end(), p, p + n) != b.end();
}

static bool find_pat(const std::vector<uint8_t>& b, const uint8_t* p, size_t n, size_t& pos) {
    if (b.size() < n) return false;
    auto it = std::search(b.begin(), b.end(), p, p + n);
    if (it == b.end()) return false;
    pos = it - b.begin();
    return true;
}

static bool discover(std::string& err) {
    std::vector<uint8_t> b;
    size_t pos = 0;

    if (!read_code(anchor::ping_write, b, 0x600)) { err = "ping_write unreadable"; return false; }
    std::vector<uintptr_t> acc, ors;
    for (size_t p = 0; p + 7 <= b.size(); ++p) {
        if (b[p] == 0x48 && b[p + 1] == 0x8D && b[p + 2] == 0x05) {
            uintptr_t T = anchor::ping_write + p + 7 + ld32(b, p + 3);
            size_t wend = std::min(b.size(), p + 7 + 40);
            for (size_t q = p + 7; q + 8 <= wend; ++q) {
                size_t k = 0;
                if (b[q] == 0x44 || b[q] == 0x4C) k = 1;
                if (b[q + k] != 0x8B) continue;
                if ((b[q + k + 1] & 0xC7) != 0x80 && (b[q + k + 1] & 0xC7) != 0x81) continue;
                int32_t disp = ld32(b, q + k + 2);
                if (disp >= 0) continue;
                uintptr_t rva = static_cast<uintptr_t>(static_cast<int64_t>(T) + disp);
                if (rva >= 0x8000000 && rva <= 0xA0000000 && rva % 4 == 0) { acc.push_back(rva); break; }
            }
        }
        if (p + 6 <= b.size() && b[p] == 0x0B && b[p + 1] == 0x05) {
            uintptr_t rva = anchor::ping_write + p + 6 + ld32(b, p + 2);
            if (rva >= 0x8000000 && rva <= 0xA0000000 && rva % 4 == 0) { acc.push_back(rva); ors.push_back(rva); }
        }
    }
    std::sort(acc.begin(), acc.end());
    acc.erase(std::unique(acc.begin(), acc.end()), acc.end());
    if (acc.size() != 18) { err = "ping_write: expected 18 accumulators"; return false; }
    std::vector<std::vector<uintptr_t>> runs;
    runs.push_back({acc[0]});
    for (size_t i = 1; i < acc.size(); ++i) {
        if (acc[i] == runs.back().back() + 4) runs.back().push_back(acc[i]);
        else runs.push_back({acc[i]});
    }
    std::vector<uintptr_t> big, iso;
    for (auto& r : runs) {
        if (r.size() == 15) big = r;
        else if (r.size() == 1) iso.push_back(r[0]);
        else { err = "ping_write: unexpected run length"; return false; }
    }
    if (big.empty() || iso.size() != 3) { err = "ping_write: expected one 15-run + 3 isolated"; return false; }
    std::sort(ors.begin(), ors.end());
    ors.erase(std::unique(ors.begin(), ors.end()), ors.end());
    size_t iso_not_or = 0, hi_or = 0;
    for (uintptr_t v : iso) if (std::find(ors.begin(), ors.end(), v) == ors.end()) ++iso_not_or;
    for (uintptr_t v : ors) if (v > big.back()) ++hi_or;
    if (iso_not_or != 1 || hi_or != 2) { err = "ping_write: accumulator classification failed"; return false; }
    off::dw_acc = acc;

    if (!read_code(anchor::peer_walk, b, 0x200)) { err = "peer_walk unreadable"; return false; }
    if (!find_pat(b, (const uint8_t*)"\x48\x81\xc1", 3, pos)) { err = "peer_walk: lock add missing"; return false; }
    off::peer_lock = lu32(b, pos + 3);
    if (!find_pat(b, (const uint8_t*)"\x48\x8b\x8b", 3, pos)) { err = "peer_walk: head mov missing"; return false; }
    off::peer_head = lu32(b, pos + 3);
    if (!find_pat(b, (const uint8_t*)"\x0b\x78", 2, pos)) { err = "peer_walk: node key or missing"; return false; }
    off::peer_node_key = b[pos + 2];
    if (!contains(b, (const uint8_t*)"\x48\x83\xf9\x03", 4)
        || !(off::peer_head > off::peer_lock && off::peer_head - off::peer_lock < 0x100)
        || off::peer_node_key % 4 != 0 || off::peer_node_key >= 0x40) {
        err = "peer_walk: layout check failed"; return false;
    }

    if (!read_code(anchor::getluasecurityflags, b, 0x600)) { err = "getluasecurityflags unreadable"; return false; }
    if (!find_pat(b, (const uint8_t*)"\x48\x81\xc1", 3, pos)) { err = "getluasecurityflags: global_state missing"; return false; }
    off::global_state = lu32(b, pos + 3);
    if (!find_pat(b, (const uint8_t*)"\x48\x8d\x8a", 3, pos)) { err = "getluasecurityflags: actor_state missing"; return false; }
    off::actor_state = lu32(b, pos + 3);
    if (!find_pat(b, (const uint8_t*)"\x48\x8b\x41", 3, pos)) { err = "getluasecurityflags: l_global missing"; return false; }
    off::l_global = b[pos + 3];
    if (!find_pat(b, (const uint8_t*)"\x44\x8b\x90", 3, pos)) { err = "getluasecurityflags: registry_free missing"; return false; }
    off::registry_free = lu32(b, pos + 3);
    if (!(off::global_state < off::actor_state && off::global_state % 4 == 0 && off::actor_state % 4 == 0
          && off::l_global < off::global_state && off::registry_free >= 0x100 && off::registry_free <= 0x2000)
        || (!contains(b, (const uint8_t*)"\xc1\xea\x1c", 3) && !contains(b, (const uint8_t*)"\xc1\xe9\x1c", 3))) {
        err = "getluasecurityflags: layout check failed"; return false;
    }

    if (!read_code(anchor::namecall_check, b, 0x200)) { err = "namecall_check unreadable"; return false; }
    if (!find_pat(b, (const uint8_t*)"\xf0\x48\x83\x8b", 4, pos) || b[pos + 8] != 0x7F) {
        err = "namecall_check: lock or 7F missing"; return false;
    }
    off::namecall_flag = lu32(b, pos + 4);
    if (off::namecall_flag % 8 != 0 || off::namecall_flag >= 0x2000
        || !contains(b, (const uint8_t*)"\x38\x17\x00\x00", 4)
        || !contains(b, (const uint8_t*)"\x38\x04\x00\x00", 4)
        || !contains(b, (const uint8_t*)"\x58\x07\x00\x00", 4)) {
        err = "namecall_check: layout check failed"; return false;
    }

    if (!read_code(anchor::sc_vtable_ref, b, 0x60)) { err = "sc_vtable_ref unreadable"; return false; }
    if (!find_pat(b, (const uint8_t*)"\x48\x8d\x05", 3, pos)) { err = "sc_vtable_ref: lea missing"; return false; }
    off::script_context_vtable = anchor::sc_vtable_ref + pos + 7 + ld32(b, pos + 3);

    if (!read_code(anchor::dm_parent_func, b, 0x40)) { err = "dm_parent_func unreadable"; return false; }
    if (!find_pat(b, (const uint8_t*)"\x48\x8b\x41", 3, pos)) { err = "dm_parent_func: parent mov missing"; return false; }
    off::dm_parent = b[pos + 3];

    if (!read_code(anchor::peer_set_func, b, 0x400)) { err = "peer_set_func unreadable"; return false; }
    if (!find_pat(b, (const uint8_t*)"\x48\xff\x46", 3, pos)) { err = "peer_set_func: size inc missing"; return false; }
    uint8_t size_delta = b[pos + 3];
    if (size_delta <= 8 || size_delta >= 0x40) { err = "peer_set_func: size delta unexpected"; return false; }
    off::peer_size = (off::peer_head - 8) + size_delta;

    off::fake_dm = anchor::fake_dm;
    off::real_dm = anchor::real_dm;
    return true;
}

static DWORD pid(const char* name) {	
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;

    PROCESSENTRY32 pe{};
    pe.dwSize = sizeof(pe);
    DWORD found = 0;

    if (Process32First(snap, &pe)) {
        do {
            if (_stricmp(pe.szExeFile, name) == 0) {
                found = pe.th32ProcessID;
                break;
            }
        } while (Process32Next(snap, &pe));
    }

    CloseHandle(snap);
    return found;
}

static uintptr_t module_base(DWORD pid, const char* name) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snap == INVALID_HANDLE_VALUE) return 0;

    MODULEENTRY32 me{};
    me.dwSize = sizeof(me);
    uintptr_t result = 0;

    if (Module32First(snap, &me)) {
        do {
            if (_stricmp(me.szModule, name) == 0) {
                result = reinterpret_cast<uintptr_t>(me.modBaseAddr);
                break;
            }
        } while (Module32Next(snap, &me));
    }

    CloseHandle(snap);
    return result;
}

static bool looks_like_ptr(uintptr_t p);
static bool is_valid_lua_state(uintptr_t L);

static bool decrypt_state(uintptr_t at, uintptr_t& outState) {
    outState = 0;
    uint32_t lo = 0, hi = 0;
    if (!read_mem(at, lo)) return false;
    if (!read_mem(at + 4, hi)) return false;
    if (lo == 0 && hi == 0) return true;
    const uint32_t key = static_cast<uint32_t>(at);
    const uintptr_t cands[3] = {
        (static_cast<uintptr_t>(static_cast<uint32_t>(hi - key)) << 32) |
         static_cast<uint32_t>(lo - key),
        (static_cast<uintptr_t>(static_cast<uint32_t>(hi ^ key)) << 32) |
         static_cast<uint32_t>(lo ^ key),
        (static_cast<uintptr_t>(static_cast<uint32_t>(key - hi)) << 32) |
         static_cast<uint32_t>(key - lo),
    };
    for (const uintptr_t L : cands) {
        if (is_valid_lua_state(L)) {
            outState = L;
            return true;
        }
    }
    return false;
}

static bool looks_like_ptr(uintptr_t p) {
    return p >= 0x10000 && p < 0x00007FFFFFFE0000ULL;
}

static bool is_valid_lua_state(uintptr_t L) {
    if (!looks_like_ptr(L)) return false;

    uintptr_t g = 0;
    if (!read_mem(L + off::l_global, g)) return false;
    if (!looks_like_ptr(g)) return false;

    uint32_t flags = 0;
    return read_mem(g + off::registry_free, flags);
}

static bool is_script_context(uintptr_t ptr) {
    if (!looks_like_ptr(ptr)) return false;
    uintptr_t s1 = 0;
    return decrypt_state(ptr + off::global_state, s1) && s1 != 0;
}

static std::vector<uintptr_t> find_all_sc(bool skip_image = false) {
    std::vector<uintptr_t> out;

    const uintptr_t want  = baseAddr + off::script_context_vtable;
    uintptr_t addr  = 0x10000;
    const uintptr_t limit = 0x00007FFFFFFE0000ULL;

    while (addr < limit) {
        MEMORY_BASIC_INFORMATION mbi{};
        if (!VirtualQueryEx(hProc, (LPCVOID)addr, &mbi, sizeof(mbi))) break;

        uintptr_t start = (uintptr_t)mbi.BaseAddress;
        uintptr_t size = (uintptr_t)mbi.RegionSize;
        if (!size) break;

        DWORD protect = mbi.Protect & 0xFF;
        bool readable = mbi.State == MEM_COMMIT
            && !(mbi.Protect & PAGE_GUARD)
            && (protect == PAGE_READONLY || protect == PAGE_READWRITE
                || protect == PAGE_WRITECOPY || protect == PAGE_EXECUTE_READ
                || protect == PAGE_EXECUTE_READWRITE || protect == PAGE_EXECUTE_WRITECOPY);

        if (skip_image && mbi.Type == MEM_IMAGE) readable = false;

        if (readable) {
            const size_t chunk = 4 << 20;
            std::vector<uint8_t> buf;
            for (uintptr_t off = 0; off < size; off += chunk) {
                size_t n = (size_t)std::min<uintptr_t>(chunk, size - off);
                buf.resize(n);
                SIZE_T got = 0;
                if (!ReadProcessMemory(hProc, (LPCVOID)(start + off), buf.data(), n, &got) || got != n)
                    continue;

                for (size_t i = 0; i + 8 <= n; i += 8) {
                    uint64_t q = 0;
                    std::memcpy(&q, buf.data() + i, 8);
                    if (q != want) continue;
                    uintptr_t candidate = start + off + i;
                    if (is_script_context(candidate)
                        && std::find(out.begin(), out.end(), candidate) == out.end())
                        out.push_back(candidate);
                }
            }
        }

        if (start + size <= addr) break;
        addr = start + size;
    }

    return out;
}
static bool state_bits(uintptr_t stateAddr, uint32_t& bits) {
    bits = 0x7;

    uintptr_t L = 0;
    if (!decrypt_state(stateAddr, L)) return false;
    if (!L) return true;

    uintptr_t g = 0;
    if (!read_mem(L + off::l_global, g) || !g) return false;

    uint32_t flags = 0;
    if (!read_mem(g + off::registry_free, flags)) return false;

    bits = (flags >> 28) & 0x7u;
    return true;
}

static uint32_t are_we_dtc(uintptr_t sc, bool& ok, uint32_t& gBits, uint32_t& aBits) {
    gBits = 0;
    aBits = 0;
    bool gOk = state_bits(sc + off::global_state, gBits);
    bool aOk = state_bits(sc + off::actor_state, aBits);
    ok = gOk && aOk;
    return ok ? (gBits & aBits) : 0;
}

static bool partial_detection_word(uint32_t& out) {
    uint32_t word = 0;
    uint32_t value = 0;

    for (uintptr_t rva : off::dw_acc) {
        if (!read_mem(baseAddr + rva, value)) return false;
        word |= value;
    }

    out = word;
    return true;
}

static bool peer_set_word(uint32_t& out) {
    for (int attempt = 0; attempt < 3; ++attempt) {
        uintptr_t x = 0;
        if (!read_mem(baseAddr + off::fake_dm, x) || !looks_like_ptr(x)) continue;

        uintptr_t dm = 0, parent = 0;
        if (!read_mem(x + off::real_dm, dm) || !looks_like_ptr(dm)) continue;
        if (!read_mem(dm + off::dm_parent, parent) || parent != 0) continue;

        uint64_t lock0 = 0, size = 0;
        if (!read_mem(x + off::peer_lock, lock0) || lock0 != 1) continue;
        if (!read_mem(x + off::peer_size, size) || size > off::peer_node_limit) continue;

        uintptr_t sentinel = 0;
        if (!read_mem(x + off::peer_head, sentinel) || !looks_like_ptr(sentinel)) continue;

        uintptr_t node = 0;
        if (!read_mem(sentinel, node) || !looks_like_ptr(node)) continue;

        uint32_t word = 0;
        uint64_t count = 0;
        bool clean = false;
        while (node != sentinel) {
            if (++count > off::peer_node_limit) break;
            uintptr_t next = 0;
            uint32_t key = 0;
            if (!read_mem(node, next) || !looks_like_ptr(next)) break;
            if (!read_mem(node + off::peer_node_key, key)) break;
            word |= key;
            node = next;
        }
        if (node == sentinel) clean = true;

        uintptr_t sentinel_after = 0;
        uint64_t lock1 = 0;
        if (!clean) continue;
        if (!read_mem(x + off::peer_head, sentinel_after) || sentinel_after != sentinel) continue;
        if (!read_mem(x + off::peer_lock, lock1) || lock1 != lock0 || lock1 != 1) continue;

        out = word;
        return true;
    }
    return false;
}

static const char* bit_tag(unsigned bit) {
    if (bit == 28) return "vm-operand";
    if (bit == 29) return "gc-object";
    if (bit == 30) return "bytecode-sig";
    if (bit == 31) return "what? how";
    return "?";
}

static const char* dw_tag(uint32_t bit) {
    switch (bit) {
        case 0x10u: return "LuaDataModelTokenMismatch";
        case 0x20u: return "PingArchitectureMismatch";
        case 0x40u: return "BytecodeHashMismatch";
        case 0x80u: return "NameTableOrPhysicsIntegrity";
        case 0x200u: return "ProtectedStringMismatch";
        case 0x10000u: return "StateMachineAnomaly";
        case 0x200000u: return "SimOrPhysicsFlagAnomaly";
        case 0x4000000u: return "FullScreenBindingCheckFailed";
        default: return nullptr;
    }
}

int main() {
    DWORD roblox_pid = pid("RobloxPlayerBeta.exe");
    if (!roblox_pid) return 1;

    hProc = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, roblox_pid);
    if (!hProc) return 1;

    baseAddr = module_base(roblox_pid, "RobloxPlayerBeta.exe");
    if (!baseAddr) return 1;

    std::string err;
    if (!discover(err)) {
        std::cout << "discovery failed: " << err << "\n" << std::flush;
        return 1;
    }

    std::vector<uintptr_t> scs;
    bool rescan = true;

    for (;;) {
        if (rescan) {
            scs = find_all_sc(true);
            rescan = false;
        }

        if (scs.empty()) {
            Sleep(500);
            rescan = true;
            continue;
        }

        bool any = false;
        uint32_t worst = 0x7, wg = 0x7, wa = 0x7;
        uint32_t namecall = 0;
        bool ncOk = true;

        for (size_t i = 0; i < scs.size(); ++i) {
            uint64_t nc = 0;
            if (!read_mem(scs[i] + off::namecall_flag, nc)) ncOk = false;
            else namecall |= static_cast<uint32_t>(nc & 0x7F);

            bool ok = false;
            uint32_t g = 0, a = 0;
            uint32_t v = are_we_dtc(scs[i], ok, g, a);

            if (!ok) continue;
            any = true;

            worst &= v;
            wg &= g;
            wa &= a;
        }

        if (!any) {
            std::cout << "failed to read state\n" << std::flush;
            Sleep(500);
            rescan = true;
            continue;
        }

        uint32_t v = worst, g = wg, a = wa;
        uint32_t pdw = 0, peer = 0;
        bool pdwOk = partial_detection_word(pdw);
        bool peerOk = peer_set_word(peer);

        std::cout << "violations: 0x" << std::hex << v
                  << (v == 0x7 ? " (clean)" : " (detected)")
                  << " g=0x" << g << " a=0x" << a
                  << " accumulated=";
        if (pdwOk) std::cout << "0x" << std::hex << pdw;
        else std::cout << "?";
        std::cout << " detection=";
        if (pdwOk && peerOk) std::cout << "0x" << std::hex << (pdw | peer);
        else std::cout << "?";
        std::cout << " namecall=";
        if (ncOk) std::cout << "0x" << std::hex << namecall;
        else std::cout << "?";
        if (pdwOk) {
            uint32_t dw = pdw | (peerOk ? peer : 0u);
            for (unsigned i = 0; i < 32; ++i) {
                const char* tag = dw_tag(1u << i);
                if ((dw & (1u << i)) && tag) std::cout << " [" << tag << "]";
            }
        }
        std::cout << std::dec;

        uint32_t cleared = (~v) & 0x7u;
        if (cleared) {
            std::cout << " cleared=";
            bool first = true;
            for (int i = 0; i < 3; ++i) {
                if (cleared & (1u << i)) {
                    if (!first) std::cout << ",";
                    std::cout << bit_tag(28 + i) << "(" << (28 + i) << ")";
                    first = false;
                }
            }
        }

        std::cout << "\n" << std::flush;
        Sleep(1000);
    }

    return 0;
}
