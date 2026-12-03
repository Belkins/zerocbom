class Zerocbom < Formula
  desc "Zero-egress, zero-dependency local CBOM (CycloneDX 1.7 / SARIF 2.1.0) CLI and MCP server for Dec 2 NSA PQC"
  homepage "https://pqcheck.vercel.app"
  # Replace <OWNER> and sha256 with the published v0.2.0 release tarball checksum from SHA256SUMS.txt
  url "https://registry.npmjs.org/zerocbom/-/zerocbom-0.2.0.tgz"
  sha256 "REPLACE_WITH_TARBALL_SHA256_FROM_RELEASE_SHA256SUMS"
  license "Apache-2.0"

  depends_on "node"

  def install
    libexec.install "bin", "src", "package.json", "LICENSE", "README.md", "server.json"
    (bin/"zerocbom").write_env_script Formula["node"].opt_bin/"node",
      "#{libexec}/bin/zerocbom.mjs"
    (bin/"zerocbom-mcp").write_env_script Formula["node"].opt_bin/"node",
      "#{libexec}/bin/zerocbom-mcp.mjs"
  end

  test do
    assert_match "zerocbom v0.2.0", shell_output("#{bin}/zerocbom version")
    assert_match "ZC-P0-AWS-ALB-MISSING-POLICY", shell_output("#{bin}/zerocbom rules")
  end
end
