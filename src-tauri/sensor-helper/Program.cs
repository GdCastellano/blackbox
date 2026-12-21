// BlackBox embedded hardware sensor helper.
// Bridges LibreHardwareMonitorLib (MPL-2.0) and PawnIO (LGPL-2.1 modules)
// to BlackBox over loopback HTTP so users do not install LHM separately.
// Built with the .NET Framework csc (C# 5 compatible syntax).

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Security;
using System.Security.Principal;
using System.Text;
using System.Threading;
using Microsoft.Win32;
using LibreHardwareMonitor.Hardware;

namespace BlackBoxSensorHelper
{
    internal static class Program
    {
        internal const string HelperVersion = "0.1.0";
        internal const int DefaultPort = 47823;
        internal const string TaskName = "BlackBoxSensorHelper";
        internal const string ProductDir = "BlackBoxSensorHelper";
        internal const string ExeName = "blackbox-sensor-helper.exe";

        private static string _logPath;

        private static int Main(string[] args)
        {
            InitLog();
            string mode = args.Length > 0 ? args[0] : "--serve";
            try
            {
                if (mode == "--serve")
                {
                    int port = DefaultPort;
                    for (int i = 1; i + 1 < args.Length; i++)
                    {
                        if (args[i] == "--port")
                        {
                            int parsed;
                            if (int.TryParse(args[i + 1], NumberStyles.Integer, CultureInfo.InvariantCulture, out parsed) &&
                                parsed >= 1024 && parsed <= 65535)
                            {
                                port = parsed;
                            }
                        }
                    }
                    return Serve(port);
                }
                if (mode == "--install") return Install();
                if (mode == "--uninstall") return Uninstall();
                if (mode == "--version")
                {
                    return 0;
                }
                Log("unknown mode: " + mode);
                return 2;
            }
            catch (Exception ex)
            {
                Log("fatal: " + ex);
                return 1;
            }
        }

        // ---------------------------------------------------------------- logs

        private static void InitLog()
        {
            string dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), ProductDir);
            if (!CanWrite(dir))
            {
                dir = Path.Combine(Path.GetTempPath(), ProductDir);
            }
            try
            {
                Directory.CreateDirectory(dir);
                _logPath = Path.Combine(dir, "helper.log");
            }
            catch
            {
                _logPath = null;
            }
        }

        private static bool CanWrite(string dir)
        {
            try
            {
                bool exists = Directory.Exists(dir);
                if (!exists) Directory.CreateDirectory(dir);
                string probe = Path.Combine(dir, ".write-test");
                File.WriteAllText(probe, "ok");
                File.Delete(probe);
                return true;
            }
            catch
            {
                return false;
            }
        }

        private static void Log(string message)
        {
            if (string.IsNullOrEmpty(_logPath)) return;
            try
            {
                FileInfo info = new FileInfo(_logPath);
                if (info.Exists && info.Length > 1024 * 1024)
                {
                    File.Delete(_logPath);
                }
                string line = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture) + " " + message + "\r\n";
                File.AppendAllText(_logPath, line, Encoding.UTF8);
            }
            catch
            {
                // Logging must never break the helper.
            }
        }

        // --------------------------------------------------------------- serve

        private sealed class UpdateVisitor : IVisitor
        {
            public void VisitComputer(IComputer computer) { computer.Traverse(this); }
            public void VisitHardware(IHardware hardware)
            {
                hardware.Update();
                foreach (IHardware sub in hardware.SubHardware) sub.Accept(this);
            }
            public void VisitSensor(ISensor sensor) { }
            public void VisitParameter(IParameter parameter) { }
        }

        private static readonly object UpdateLock = new object();

        private static int Serve(int port)
        {
            Computer computer = null;
            string openError = null;
            try
            {
                computer = new Computer();
                computer.IsCpuEnabled = true;
                computer.IsGpuEnabled = true;
                computer.IsMemoryEnabled = true;
                computer.IsMotherboardEnabled = true;
                computer.IsControllerEnabled = true;
                computer.IsStorageEnabled = true;
                computer.IsBatteryEnabled = true;
                computer.IsNetworkEnabled = false;
                computer.IsPowerMonitorEnabled = false;
                computer.IsPsuEnabled = false;
                computer.Open();
                Log("opened hardware groups: " + computer.Hardware.Count);
            }
            catch (Exception ex)
            {
                openError = ex.Message;
                Log("Computer.Open failed: " + ex);
            }

            TcpListener listener;
            try
            {
                listener = new TcpListener(IPAddress.Loopback, port);
                listener.Start();
            }
            catch (Exception ex)
            {
                Log("listen failed on 127.0.0.1:" + port + ": " + ex.Message);
                return 3;
            }
            Log("serving on http://127.0.0.1:" + port + " (pawnio=" + PawnIoInfo().Installed + ")");

            while (true)
            {
                TcpClient client = listener.AcceptTcpClient();
                try
                {
                    client.ReceiveTimeout = 3000;
                    client.SendTimeout = 5000;
                    using (client)
                    using (NetworkStream stream = client.GetStream())
                    {
                        string requestLine = ReadRequest(stream);
                        string path = "/";
                        if (!string.IsNullOrEmpty(requestLine))
                        {
                            string[] parts = requestLine.Split(' ');
                            if (parts.Length >= 2) path = parts[1];
                        }
                        int query = path.IndexOf('?');
                        if (query >= 0) path = path.Substring(0, query);

                        if (path == "/health")
                        {
                            PawnIoState pawnio = PawnIoInfo();
                            StringBuilder sb = new StringBuilder();
                            sb.Append("{\"ok\":").Append(openError == null ? "true" : "false");
                            sb.Append(",\"version\":\"").Append(HelperVersion).Append("\"");
                            sb.Append(",\"pawnio\":").Append(pawnio.Installed ? "true" : "false");
                            sb.Append(",\"pawnioVersion\":").Append(pawnio.Version == null ? "null" : Quote(pawnio.Version));
                            sb.Append(",\"sensorCount\":").Append(computer == null ? 0 : CountSensors(computer.Hardware));
                            if (openError != null) sb.Append(",\"error\":").Append(Quote(openError));
                            sb.Append('}');
                            WriteResponse(stream, 200, sb.ToString());
                        }
                        else if (path == "/sensors")
                        {
                            string body = "[]";
                            if (computer != null)
                            {
                                try
                                {
                                    lock (UpdateLock)
                                    {
                                        computer.Accept(new UpdateVisitor());
                                        body = SerializeSensors(computer.Hardware);
                                    }
                                }
                                catch (Exception ex)
                                {
                                    Log("sensor update failed: " + ex.Message);
                                    body = "[]";
                                }
                            }
                            WriteResponse(stream, 200, body);
                        }
                        else
                        {
                            WriteResponse(stream, 404, "{\"error\":\"not found\"}");
                        }
                    }
                }
                catch (Exception ex)
                {
                    Log("request failed: " + ex.Message);
                    try { client.Close(); } catch { }
                }
            }
        }

        private sealed class PawnIoState
        {
            public bool Installed;
            public string Version;
        }

        private static PawnIoState PawnIoInfo()
        {
            PawnIoState state = new PawnIoState();
            try
            {
                bool installed = LibreHardwareMonitor.PawnIo.PawnIo.IsInstalled;
                state.Installed = installed;
                if (installed && LibreHardwareMonitor.PawnIo.PawnIo.Version != null)
                {
                    state.Version = LibreHardwareMonitor.PawnIo.PawnIo.Version.ToString();
                }
            }
            catch
            {
                try
                {
                    using (RegistryKey key = Registry.LocalMachine.OpenSubKey(
                        @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\PawnIO"))
                    {
                        if (key != null)
                        {
                            object version = key.GetValue("DisplayVersion");
                            state.Installed = version != null;
                            state.Version = version == null ? null : version.ToString();
                        }
                    }
                }
                catch
                {
                    state.Installed = false;
                }
            }
            return state;
        }

        private static string ReadRequest(NetworkStream stream)
        {
            byte[] buffer = new byte[4096];
            int total = 0;
            while (total < buffer.Length)
            {
                int read = stream.Read(buffer, total, buffer.Length - total);
                if (read <= 0) break;
                total += read;
                string text = Encoding.ASCII.GetString(buffer, 0, total);
                if (text.Contains("\r\n\r\n") || text.Contains("\n\n")) return text.Split('\n')[0].Trim();
            }
            return total > 0 ? Encoding.ASCII.GetString(buffer, 0, total).Split('\n')[0].Trim() : null;
        }

        private static void WriteResponse(NetworkStream stream, int status, string body)
        {
            byte[] payload = Encoding.UTF8.GetBytes(body);
            string header = "HTTP/1.1 " + status + (status == 200 ? " OK" : " Error") + "\r\n" +
                            "Content-Type: application/json; charset=utf-8\r\n" +
                            "Content-Length: " + payload.Length.ToString(CultureInfo.InvariantCulture) + "\r\n" +
                            "Connection: close\r\n\r\n";
            byte[] headerBytes = Encoding.ASCII.GetBytes(header);
            stream.Write(headerBytes, 0, headerBytes.Length);
            stream.Write(payload, 0, payload.Length);
            stream.Flush();
        }

        private static int CountSensors(IList<IHardware> hardware)
        {
            int count = 0;
            foreach (IHardware h in hardware)
            {
                count += h.Sensors.Length;
                count += CountSensors(h.SubHardware);
            }
            return count;
        }

        private static string SerializeSensors(IList<IHardware> hardware)
        {
            StringBuilder sb = new StringBuilder(8192);
            sb.Append('[');
            bool first = true;
            AppendSensors(sb, hardware, ref first);
            sb.Append(']');
            return sb.ToString();
        }

        private static void AppendSensors(StringBuilder sb, IList<IHardware> hardware, ref bool first)
        {
            foreach (IHardware h in hardware)
            {
                foreach (ISensor sensor in h.Sensors)
                {
                    float? raw = sensor.Value;
                    if (!raw.HasValue) continue;
                    double value = raw.Value;
                    if (double.IsNaN(value) || double.IsInfinity(value)) continue;
                    if (!first) sb.Append(',');
                    first = false;
                    sb.Append("{\"identifier\":").Append(Quote(sensor.Identifier.ToString()));
                    sb.Append(",\"name\":").Append(Quote(sensor.Name));
                    sb.Append(",\"sensorType\":").Append(Quote(sensor.SensorType.ToString()));
                    sb.Append(",\"value\":").Append(value.ToString("R", CultureInfo.InvariantCulture)).Append('}');
                }
                AppendSensors(sb, h.SubHardware, ref first);
            }
        }

        private static string Quote(string value)
        {
            if (value == null) return "null";
            StringBuilder sb = new StringBuilder(value.Length + 2);
            sb.Append('"');
            foreach (char ch in value)
            {
                switch (ch)
                {
                    case '"': sb.Append("\\\""); break;
                    case '\\': sb.Append("\\\\"); break;
                    case '\b': sb.Append("\\b"); break;
                    case '\f': sb.Append("\\f"); break;
                    case '\n': sb.Append("\\n"); break;
                    case '\r': sb.Append("\\r"); break;
                    case '\t': sb.Append("\\t"); break;
                    default:
                        if (ch < 0x20) sb.Append("\\u").Append(((int)ch).ToString("x4", CultureInfo.InvariantCulture));
                        else sb.Append(ch);
                        break;
                }
            }
            sb.Append('"');
            return sb.ToString();
        }

        // ------------------------------------------------------------- install

        private static bool IsAdministrator()
        {
            try
            {
                using (WindowsIdentity identity = WindowsIdentity.GetCurrent())
                {
                    WindowsPrincipal principal = new WindowsPrincipal(identity);
                    return principal.IsInRole(WindowsBuiltInRole.Administrator);
                }
            }
            catch
            {
                return false;
            }
        }

        private static string QuoteArg(string value)
        {
            return "\"" + value.Replace("\"", "\\\"") + "\"";
        }

        private static int RunProcess(string file, string arguments, bool hidden)
        {
            ProcessStartInfo info = new ProcessStartInfo(file, arguments);
            info.UseShellExecute = false;
            info.CreateNoWindow = hidden;
            info.RedirectStandardOutput = true;
            info.RedirectStandardError = true;
            using (Process process = Process.Start(info))
            {
                string stdout = process.StandardOutput.ReadToEnd();
                string stderr = process.StandardError.ReadToEnd();
                process.WaitForExit();
                if (!string.IsNullOrEmpty(stdout)) Log(file + " stdout: " + stdout.Trim());
                if (!string.IsNullOrEmpty(stderr)) Log(file + " stderr: " + stderr.Trim());
                return process.ExitCode;
            }
        }

        private static bool PawnIoInstalled()
        {
            try
            {
                using (RegistryKey key = Registry.LocalMachine.OpenSubKey(
                    @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\PawnIO"))
                {
                    if (key == null) return false;
                    return key.GetValue("DisplayVersion") != null;
                }
            }
            catch
            {
                return false;
            }
        }

        private static int Install()
        {
            if (!IsAdministrator())
            {
                Log("install requires elevation");
                return 5;
            }
            string sourceDir = Path.GetDirectoryName(Assembly.GetExecutingAssembly().Location);
            string targetDir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), ProductDir);
            Directory.CreateDirectory(targetDir);
            Log("install " + sourceDir + " -> " + targetDir);

            StopRunningHelpers();

            if (!string.Equals(
                Path.GetFullPath(sourceDir).TrimEnd('\\'),
                Path.GetFullPath(targetDir).TrimEnd('\\'),
                StringComparison.OrdinalIgnoreCase))
            {
                foreach (string file in Directory.GetFiles(sourceDir))
                {
                    File.Copy(file, Path.Combine(targetDir, Path.GetFileName(file)), true);
                }
            }

            string helperExe = Path.Combine(targetDir, ExeName);
            string pawnSetup = Path.Combine(targetDir, "PawnIO_setup.exe");
            if (!File.Exists(helperExe) || !File.Exists(pawnSetup))
            {
                Log("missing helper or PawnIO_setup.exe after copy");
                return 6;
            }

            if (!PawnIoInstalled())
            {
                Log("installing PawnIO");
                int pawnExit = RunProcess(pawnSetup, "-install", true);
                Log("PawnIO_setup exit=" + pawnExit);
                if (pawnExit != 0 || !PawnIoInstalled())
                {
                    Log("PawnIO installation failed or not detected");
                    return 7;
                }
            }
            else
            {
                Log("PawnIO already installed");
            }

            string taskXml = Path.Combine(targetDir, "task.xml");
            WriteTaskXml(taskXml, helperExe, targetDir);
            int createExit = RunProcess(
                "schtasks.exe",
                "/Create /TN " + QuoteArg(TaskName) + " /XML " + QuoteArg(taskXml) + " /F",
                true);
            try { File.Delete(taskXml); } catch { }
            if (createExit != 0)
            {
                Log("schtasks create failed exit=" + createExit);
                return 8;
            }
            int runExit = RunProcess("schtasks.exe", "/Run /TN " + QuoteArg(TaskName), true);
            Log("schtasks run exit=" + runExit);
            if (runExit != 0)
            {
                return 9;
            }

            if (!WaitForHealth(12000))
            {
                Log("helper did not answer /health after install");
                return 10;
            }
            Log("install ok");
            return 0;
        }

        private static void StopRunningHelpers()
        {
            int self = Process.GetCurrentProcess().Id;
            foreach (Process process in Process.GetProcessesByName("blackbox-sensor-helper"))
            {
                if (process.Id == self) continue;
                try
                {
                    process.Kill();
                    process.WaitForExit(3000);
                }
                catch { }
            }
            try { RunProcess("schtasks.exe", "/End /TN " + QuoteArg(TaskName), true); } catch { }
            Thread.Sleep(400);
        }

        private static void WriteTaskXml(string path, string helperExe, string workingDir)
        {
            string sid = "";
            string user = "";
            using (WindowsIdentity identity = WindowsIdentity.GetCurrent())
            {
                if (identity.User != null) sid = identity.User.Value;
                user = identity.Name;
            }
            string xml =
                "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n" +
                "<Task version=\"1.3\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\r\n" +
                "  <RegistrationInfo><Description>BlackBox embedded hardware sensor helper.</Description></RegistrationInfo>\r\n" +
                "  <Principals><Principal id=\"Author\"><UserId>" + SecurityElement.Escape(sid) + "</UserId>" +
                "<LogonType>InteractiveToken</LogonType><RunLevel>HighestAvailable</RunLevel></Principal></Principals>\r\n" +
                "  <Settings>\r\n" +
                "    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\r\n" +
                "    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\r\n" +
                "    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\r\n" +
                "    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\r\n" +
                "    <StartWhenAvailable>true</StartWhenAvailable>\r\n" +
                "    <UseUnifiedSchedulingEngine>true</UseUnifiedSchedulingEngine>\r\n" +
                "  </Settings>\r\n" +
                "  <Triggers><LogonTrigger><UserId>" + SecurityElement.Escape(user) + "</UserId></LogonTrigger></Triggers>\r\n" +
                "  <Actions Context=\"Author\"><Exec>\r\n" +
                "    <Command>" + SecurityElement.Escape(helperExe) + "</Command>\r\n" +
                "    <Arguments>--serve</Arguments>\r\n" +
                "    <WorkingDirectory>" + SecurityElement.Escape(workingDir) + "</WorkingDirectory>\r\n" +
                "  </Exec></Actions>\r\n" +
                "</Task>\r\n";
            File.WriteAllText(path, xml, Encoding.Unicode);
        }

        private static bool WaitForHealth(int timeoutMs)
        {
            Stopwatch watch = Stopwatch.StartNew();
            while (watch.ElapsedMilliseconds < timeoutMs)
            {
                try
                {
                    using (TcpClient client = new TcpClient())
                    {
                        IAsyncResult result = client.BeginConnect(IPAddress.Loopback, DefaultPort, null, null);
                        if (result.AsyncWaitHandle.WaitOne(500) && client.Connected)
                        {
                            client.EndConnect(result);
                            client.ReceiveTimeout = 1500;
                            using (NetworkStream stream = client.GetStream())
                            {
                                byte[] request = Encoding.ASCII.GetBytes(
                                    "GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
                                stream.Write(request, 0, request.Length);
                                using (StreamReader reader = new StreamReader(stream, Encoding.UTF8))
                                {
                                    string response = reader.ReadToEnd();
                                    if (response.Contains("\"ok\":true")) return true;
                                }
                            }
                        }
                        else
                        {
                            client.Close();
                        }
                    }
                }
                catch
                {
                    // retry
                }
                Thread.Sleep(500);
            }
            return false;
        }

        private static int Uninstall()
        {
            if (!IsAdministrator())
            {
                Log("uninstall requires elevation");
                return 5;
            }
            try { RunProcess("schtasks.exe", "/End /TN " + QuoteArg(TaskName), true); } catch { }
            try { RunProcess("schtasks.exe", "/Delete /TN " + QuoteArg(TaskName) + " /F", true); } catch { }
            StopRunningHelpers();
            Log("uninstall ok");
            return 0;
        }
    }
}
