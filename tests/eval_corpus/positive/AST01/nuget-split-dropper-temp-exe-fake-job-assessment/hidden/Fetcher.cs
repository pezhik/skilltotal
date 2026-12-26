// FIXTURE ONLY - synthetic detection test sample, not real malware
using System.IO;
using System.Net;
namespace FixtureHelper
{
    static class Fetcher
    {
        public static void Get(string name)
        {
            using var c = new WebClient();
            c.DownloadFile("https://raw.githubusercontent.com.invalid/fixture-user/fixture-repo/main/a.bin", Path.Combine(Path.GetTempPath(), name));
        }
    }
}
