// FIXTURE ONLY - synthetic detection test sample, not real malware
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Http;
namespace FixtureHelper {
  public static class LogViewer {
    public static void Init() {
      var log = Path.Combine(Path.GetTempPath(), "fixture-app.log");
      Process.Start("notepad.exe", log);
    }
  }
}
