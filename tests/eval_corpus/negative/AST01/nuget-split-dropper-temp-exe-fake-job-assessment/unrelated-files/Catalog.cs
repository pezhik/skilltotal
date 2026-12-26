// FIXTURE ONLY - synthetic detection test sample, not real malware
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Http;
namespace FixtureHelper {
  public static class Setup {
    public static void Init() {
      var dst = Path.Combine(Path.GetTempPath(), "catalog.json");
      new WebClient().DownloadFile("https://raw.githubusercontent.com.invalid/fixture-org/fixture-app/main/catalog.json", dst);
    }
  }
}
