// InterruptWarden.exe: runs the embedded InterruptWarden.ps1 inside this process (no console, no .bat).
// Built by Build.ps1 with the C# compiler that ships with Windows, so keep this to C# 5.
using System;
using System.IO;
using System.Management.Automation;
using System.Management.Automation.Runspaces;
using System.Reflection;
using System.Threading;
using System.Windows.Forms;

[assembly: AssemblyTitle("Interrupt Warden")]
[assembly: AssemblyProduct("Interrupt Warden")]
[assembly: AssemblyVersion("1.0.0.0")]
[assembly: AssemblyFileVersion("1.0.0.0")]
[assembly: System.Runtime.Versioning.TargetFramework(".NETFramework,Version=v4.8")]

static class Launcher
{
    [STAThread]
    static int Main(string[] args)
    {
        try
        {
            // Same effect as "powershell.exe -ExecutionPolicy Bypass", for this process only.
            Environment.SetEnvironmentVariable("PSExecutionPolicyPreference", "Bypass");

            string source;
            using (Stream s = Assembly.GetExecutingAssembly().GetManifestResourceStream("InterruptWarden.ps1"))
            using (StreamReader r = new StreamReader(s))
                source = r.ReadToEnd();

            using (Runspace rs = RunspaceFactory.CreateRunspace(InitialSessionState.CreateDefault()))
            {
                rs.ApartmentState = ApartmentState.STA;          // WPF needs STA
                rs.ThreadOptions = PSThreadOptions.UseCurrentThread;
                rs.Open();
                using (PowerShell ps = PowerShell.Create())
                {
                    ps.Runspace = rs;
                    ps.AddScript(source);
                    ps.AddParameter("AppDir", AppDomain.CurrentDomain.BaseDirectory.TrimEnd('\\'));
                    ps.AddParameter("AppSource", source);
                    foreach (string a in args)
                        if (string.Equals(a, "-NoCache", StringComparison.OrdinalIgnoreCase))
                            ps.AddParameter("NoCache", true);
                    ps.Invoke();
                }
            }
            return 0;
        }
        catch (Exception ex)
        {
            MessageBox.Show("Interrupt Warden could not start or had to close:\n\n" + ex.Message,
                "Interrupt Warden", MessageBoxButtons.OK, MessageBoxIcon.Error);
            return 1;
        }
    }
}
