#include "bsd_legacy_core.h"

#include <cstdio>
#include <cstdlib>
#include <iostream>
#include <string>

static std::string run_capture(const char* cmd) {
    std::string out;
    FILE* fp = popen(cmd, "r");
    if (!fp) return out;
    char buf[512];
    while (std::fgets(buf, sizeof(buf), fp) != NULL) {
        out += buf;
    }
    pclose(fp);
    return out;
}

int main(int argc, char** argv) {
    if (argc < 2) {
        std::cout << "UniMount BSD Legacy CLI v2.0.0 (Pure C++11 POSIX)\n"
                  << "Usage:\n"
                  << "  unimount-legacy version\n"
                  << "  unimount-legacy probe <device_or_image>\n"
                  << "  unimount-legacy mounts\n"
                  << "  unimount-legacy locks <mount_point>\n";
        return 0;
    }

    std::string cmd = argv[1];
    if (cmd == "version" || cmd == "--version" || cmd == "-V") {
        std::cout << "unimount-legacy 2.0.0 (BSD Family C++11 POSIX)\n";
        return 0;
    }
    if (cmd == "probe" && argc >= 3) {
        auto r = unimount_bsd_legacy::inspect_superblock_file(argv[2]);
        if (!r.detected) {
            std::cout << "unknown\n";
            return 1;
        }
        std::cout << "fs=" << r.fs
                  << " label=" << (r.label.empty() ? "-" : r.label)
                  << " encrypted=" << (r.encrypted ? "true" : "false") << "\n";
        return 0;
    }
    if (cmd == "mounts") {
        std::string raw = run_capture("/sbin/mount -p 2>/dev/null || /sbin/mount 2>/dev/null");
        auto list = unimount_bsd_legacy::parse_bsd_mounts(raw);
        for (size_t i = 0; i < list.size(); i++) {
            std::cout << list[i].device << " -> " << list[i].mount_point
                      << " [" << list[i].fs_type << (list[i].read_only ? ",ro" : ",rw") << "]\n";
        }
        return 0;
    }
    if (cmd == "locks" && argc >= 3) {
        std::string mp = argv[2];
        if (!unimount_bsd_legacy::is_valid_bsd_mount_point(mp)) {
            std::cerr << "Refusing invalid/system mount point.\n";
            return 2;
        }
        std::string raw = run_capture(("/usr/bin/fstat -f '" + mp + "' 2>/dev/null").c_str());
        auto locks = unimount_bsd_legacy::parse_bsd_fstat(raw);
        for (size_t i = 0; i < locks.size(); i++) {
            std::cout << "PID=" << locks[i].pid << " USER=" << locks[i].user
                      << " CMD=" << locks[i].command << "\n";
        }
        return 0;
    }

    std::cerr << "Invalid arguments.\n";
    return 2;
}
