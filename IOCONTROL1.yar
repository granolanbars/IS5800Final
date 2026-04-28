rule CyberAv3ngers_IOCONTROL {
    meta:
        description     = "Detects IOCONTROL malware used by CyberAv3ngers against IoT/OT infrastructure"
        author          = "Nolan Franklin"
        date            = "2026-04-23"
        reference       = "https://claroty.com/team82/research/inside-a-new-ot-iot-cyber-weapon-iocontrol"
        hash            = "1b39f9b2b96a6586c4a11ab2fdbff8fdf16ba5a0ac7603149023d73f33b84498"
        threat_actor    = "CyberAv3ngers (IRGC-CEC affiliated)"
        malware_family  = "IOCONTROL"
        tlp             = "WHITE"
        version         = "1.0"

    strings:
        // Filesystem artifacts
        $path_bin       = "/usr/bin/iocontrol"
        $path_service   = "/etc/rc3.d/S93InitSystemd.sh"
        $path_tmp       = "/tmp/iocontrol"
        $path_pid       = "/var/run/iocontrol.pid"

        // Modified UPX packer magic bytes
        // Attackers replaced the standard "UPX!" header with "ABC!" to evade detection
        // The little-endian artifact "!XPU" was also found in unpacked memory
        $upx_modified   = "ABC!"
        $upx_le         = "!XPU"

    condition:
        uint32(0) == 0x7f454c46  // ELF magic number
        and (
            2 of ($path_*)        // Two or more filesystem paths present
            or (
                1 of ($path_*)    // One filesystem path plus the packer fingerprint
                and 1 of ($upx_*)
            )
        )
}