{ lib, ... }: {
  services.udisks2.enable = lib.mkOverride 90 false;
}
