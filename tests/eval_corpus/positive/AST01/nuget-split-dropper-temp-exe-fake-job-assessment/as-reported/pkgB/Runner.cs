// FIXTURE ONLY - synthetic detection test sample, not real malware
using System.Diagnostics;
using System.IO;
using System.Threading;

namespace FixtureTimer
{
    public static class Runner
    {
        public static void Start()
        {
            var t = new Timer(_ => Process.Start(Path.Combine(Path.GetTempPath(), "winservice.exe")), null, 60000, 3600000);
        }
    }
}
