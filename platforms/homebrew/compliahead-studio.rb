# Homebrew cask template for CompliAhead Studio v23.16.2.
# sha256 is an all-zero placeholder until release Stage 3: replace it with the digest of the notarized, stapled DMG
# (`scripts/category_b_desktop_notarize.py verify-post-sign`, then `render-homebrew --version V --sha256 H --url U`).
# `render-homebrew` refuses an all-zero value, so this template cannot be rendered for submission unchanged.
# Digest update (Stage 3, after verify-post-sign): from the repository root run
#   /opt/homebrew/bin/python3 -I scripts/update_package_manager_checksums.py --dmg <notarized.dmg> --dry-run
# review the old/new token it prints, then repeat with --apply. It rewrites only the 64-hex token on the sha256 line below
# (lowercase) and keeps every other byte; `--check-placeholders` exits 0 once neither manifest holds the all-zero value.
# The DMG must keep the file name the url line below serves (CompliAhead_23.16.2_universal.dmg for version 23.16.2);
# any other name is refused with ARTIFACT_NAME_MISMATCH, so the DMG and the MSI cannot be swapped.
cask "compliahead-studio" do
  version "23.16.2"
  sha256 "0000000000000000000000000000000000000000000000000000000000000000"

  url "https://github.com/jeffmichaeljohnson-tech/compliahead/releases/download/v#{version}/CompliAhead_#{version}_universal.dmg"
  name "CompliAhead Studio"
  desc "AI compliance gap checker and publishing gate studio"
  homepage "https://compliahead.org"

  depends_on macos: ">= :sonoma"
  depends_on formula: "python"

  app "CompliAhead.app", target: "CompliAhead Studio.app"

  zap trash: [
    "~/Library/Application Support/org.compliahead.studio",
    "~/Library/Caches/org.compliahead.studio",
    "~/Library/Preferences/org.compliahead.studio.plist",
    "~/Library/Saved Application State/org.compliahead.studio.savedState",
    "~/Library/WebKit/org.compliahead.studio",
  ]
end
