using System.Text;
class Program {
 static async Task<int> Main() {
  if(Environment.GetEnvironmentVariable("GITHUB_ACTIONS")!="true")return 3;
  Console.OutputEncoding=Encoding.UTF8;
  return await Probe.Run();
 }
}
