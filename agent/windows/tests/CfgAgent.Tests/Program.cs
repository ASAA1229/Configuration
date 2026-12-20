using Cfg.Agent.Tests;

if (args.Length > 0 && args[0] == "e2e") return await E2eDriver.Run(args);
UnitTests.Register();
IntegrationTests.Register();
RolloverTests.Register();
RegistryTests.Register();
int pass = 0, fail = 0;
foreach (var (name, body) in T.All)
{
    try { await body(); pass++; Console.WriteLine("PASS  " + name); }
    catch (Exception ex) { fail++; Console.WriteLine("FAIL  " + name + "\n      " + ex.Message.Replace("\n", "\n      ")); if (ex.StackTrace != null) Console.WriteLine("      " + ex.StackTrace.Split('\n')[0].Trim()); }
}
Console.WriteLine($"\n{pass} passed, {fail} failed, {pass + fail} total");
return fail == 0 ? 0 : 1;
