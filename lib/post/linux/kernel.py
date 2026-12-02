#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Linux kernel hardening and fingerprint probes for exploit suggestion modules.

Expects :meth:`cmd_exec` on the mixed-in post module (typically :class:`lib.post.file.File`).
"""


class Kernel:
    """Read ``/proc``/``uname`` sysfs knobs to assess exploit feasibility."""

    def aslr_enabled(self) -> bool:
        """Return whether ``randomize_va_space`` is full or partial (1 or 2)."""
        aslr = self.cmd_exec("cat /proc/sys/kernel/randomize_va_space").strip()
        if aslr == "1" or aslr == "2":
            return True
        return False

    def exec_shield_enabled(self) -> bool:
        """Return whether legacy exec-shield is enabled (older kernels)."""
        if self.cmd_exec("cat /proc/sys/kernel/exec-shield") == "1":
            return True
        return False

    def cpu_flags(self) -> str:
        """Return the CPU ``flags`` field from ``/proc/cpuinfo``."""
        return self.cmd_exec("cat /proc/cpuinfo | grep flags").split(":")[1].strip()

    def dmesg_restrict(self) -> bool:
        """Return whether ``dmesg_restrict`` hides kernel messages from unprivileged users."""
        if self.cmd_exec("cat /proc/sys/kernel/dmesg_restrict") == "1":
            return True
        return False

    def grsec_installed(self) -> bool:
        """Return whether grsecurity is reported as enabled."""
        if self.cmd_exec("cat /proc/sys/kernel/grsecurity/grsec_enabled") == "1":
            return True
        return False

    def kernel_arch(self) -> str:
        """Machine hardware name from ``uname -m``."""
        return self.cmd_exec("uname -m").strip()

    def kernel_modules(self) -> list:
        """Loaded modules as a list of ``lsmod`` lines."""
        return self.cmd_exec("lsmod").split("\n")

    def kernel_name(self) -> str:
        """Kernel name from ``uname -s``."""
        return self.cmd_exec("uname -s").strip()

    def kernel_release(self) -> str:
        """Kernel release from ``uname -r``."""
        return self.cmd_exec("uname -r").strip()

    def kernel_version(self) -> str:
        """Kernel version string from ``uname -v``."""
        return self.cmd_exec("uname -v").strip()

    def kpti_enabled(self) -> bool:
        """Heuristic KPTI check via ``kptr_restrict`` (naming legacy)."""
        if self.cmd_exec("cat /proc/sys/kernel/kptr_restrict") == "0":
            return True
        return False

    def mmap_min_addr(self) -> str:
        """Minimum mmap address from ``vm.mmap_min_addr``."""
        return self.cmd_exec("cat /proc/sys/vm/mmap_min_addr").strip()

    def smap_enabled(self) -> bool:
        """Return whether SMAP-related sysctl reads as enabled."""
        if self.cmd_exec("cat /proc/sys/kernel/soft_mmu_enabled") == "1":
            return True
        return False

    def unprivileged_bpf_disabled(self) -> bool:
        """Return whether unprivileged BPF is disabled (``1``)."""
        if self.cmd_exec("cat /proc/sys/kernel/unprivileged_bpf_disabled") == "1":
            return True
        return False