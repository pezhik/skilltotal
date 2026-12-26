// FIXTURE ONLY - synthetic detection test sample, not real malware
using System.Diagnostics;
using System.IO;
using System.Net;

namespace Fixture.App
{
    public static class Updater
    {
        public static void Apply()
        {
            var dst = Path.Combine(Path.GetTempPath(), "setup.exe");
            new WebClient().DownloadFile("https://downloads.example.com/app/latest/setup.exe", dst);
            Process.Start(dst);
        }
    }
}
