{ lib, ... }: {
  services.geoclue2.enable = lib.mkOverride 90 false;
}
