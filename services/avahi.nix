{ lib, ... }: {
  services.avahi.enable = lib.mkOverride 90 false;
}
