#!/bin/sh
# Prints the Homebrew formula for one microsoft-defender-mcp release
# (Formula/microsoft-defender-mcp.rb in bitbytelabio/homebrew-tap). The release workflow runs it
# after uploading the binaries; the shas are the first field of each
# `microsoft-defender-mcp-server-<version>-<target>.tar.gz.sha256`:
#
#   .github/scripts/render-homebrew-formula.sh <version> <sha-macos-arm64> <sha-macos-x86_64> <sha-linux-arm64> <sha-linux-x86_64>
#
# URLs spell out the version: Homebrew scans the formula's version from them
# (`brew audit --strict` rejects a redundant `version` line).
set -eu

if [ "$#" -ne 5 ]; then
  echo "usage: $0 <version> <sha-macos-arm64> <sha-macos-x86_64> <sha-linux-arm64> <sha-linux-x86_64>" >&2
  exit 2
fi

sed -e "s/@VERSION@/$1/g" -e "s/@SHA_MACOS_ARM@/$2/" -e "s/@SHA_MACOS_INTEL@/$3/" \
  -e "s/@SHA_LINUX_ARM@/$4/" -e "s/@SHA_LINUX_INTEL@/$5/" <<'EOF'
class MicrosoftDefenderMcp < Formula
  desc "MCP server for Microsoft Defender XDR and Defender for Endpoint"
  homepage "https://github.com/bitbytelabio/microsoft-defender-mcp"
  license "MIT"

  livecheck do
    url :stable
    strategy :github_latest
  end

  on_macos do
    on_arm do
      url "https://github.com/bitbytelabio/microsoft-defender-mcp/releases/download/v@VERSION@/microsoft-defender-mcp-server-@VERSION@-aarch64-apple-darwin.tar.gz"
      sha256 "@SHA_MACOS_ARM@"
    end
    on_intel do
      url "https://github.com/bitbytelabio/microsoft-defender-mcp/releases/download/v@VERSION@/microsoft-defender-mcp-server-@VERSION@-x86_64-apple-darwin.tar.gz"
      sha256 "@SHA_MACOS_INTEL@"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/bitbytelabio/microsoft-defender-mcp/releases/download/v@VERSION@/microsoft-defender-mcp-server-@VERSION@-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "@SHA_LINUX_ARM@"
    end
    on_intel do
      url "https://github.com/bitbytelabio/microsoft-defender-mcp/releases/download/v@VERSION@/microsoft-defender-mcp-server-@VERSION@-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "@SHA_LINUX_INTEL@"
    end
  end

  def install
    bin.install "microsoft-defender-mcp-server"
  end

  def caveats
    <<~EOS
      Speaks MCP 2026-07-28 only. Set AZURE_TENANT_ID, AZURE_CLIENT_ID and
      AZURE_CLIENT_SECRET (or pass --auth-mode user), then register
        #{opt_bin}/microsoft-defender-mcp-server
      with your MCP client. Configuration:
        https://github.com/bitbytelabio/microsoft-defender-mcp#configuration
    EOS
  end

  test do
    assert_equal "microsoft-defender-mcp-server #{version}",
                 shell_output("#{bin}/microsoft-defender-mcp-server --version").strip
  end
end
EOF
