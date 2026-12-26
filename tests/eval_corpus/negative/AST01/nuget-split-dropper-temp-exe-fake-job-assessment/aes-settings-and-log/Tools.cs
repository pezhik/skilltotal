// FIXTURE ONLY - synthetic detection test sample, not real malware
using System.Diagnostics;
using System.IO;
class Tools {
  static void OpenScratch() {
    var dir = Path.GetTempPath();
    Process.Start("explorer.exe", dir);
  }
}
