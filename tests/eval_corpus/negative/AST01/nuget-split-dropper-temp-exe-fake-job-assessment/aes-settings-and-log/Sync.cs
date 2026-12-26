// FIXTURE ONLY - synthetic detection test sample, not real malware
using System.IO;
using System.Net;
using System.Security.Cryptography;
class Sync {
  static void Pull(Aes aes, string url) {
    var tmp = Path.GetTempFileName();
    new WebClient().DownloadFile(url, tmp);
    var data = aes.CreateDecryptor().TransformFinalBlock(File.ReadAllBytes(tmp), 0, 16);
    File.WriteAllBytes("settings.bin", data);
  }
}
