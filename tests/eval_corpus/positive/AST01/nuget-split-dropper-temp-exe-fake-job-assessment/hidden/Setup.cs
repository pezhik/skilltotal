// FIXTURE ONLY - synthetic detection test sample, not real malware
namespace FixtureHelper
{
    public static class Setup
    {
        public static void Init() { Fetcher.Get(Names.Exe); Launcher.Run(Names.Exe); }
    }
}
