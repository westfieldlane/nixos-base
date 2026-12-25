{ config, lib, ... }:
{
  systemd.services = lib.mkIf config.hardware.bluetooth.enable {
    bluetooth.serviceConfig = {
      ProtectKernelTunables = lib.mkOverride 90 true;
      ProtectKernelModules = lib.mkOverride 90 true;
      ProtectKernelLogs = lib.mkDefault true;
      ProtectHostname = lib.mkDefault true;
      ProtectControlGroups = lib.mkDefault true;
      ProtectProc = lib.mkDefault "invisible";
      SystemCallArchitectures = lib.mkDefault "native";
      SystemCallFilter = [
        "~@obsolete"
        "~@cpu-emulation"
        "~@swap"
        "~@reboot"
        "~@mount"
      ];
    };
  };
}
