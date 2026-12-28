using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

namespace NotesApp
{
    static class NativePrefs
    {
        static readonly UIntPtr HKEY_CURRENT_USER = new UIntPtr(0x80000001u);
        const uint KEY_READ = 0x20019;
        const uint KEY_SET_VALUE = 0x0002;
        const uint REG_SZ = 1;

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern int RegOpenKeyExW(
            UIntPtr hKey,
            string lpSubKey,
            uint ulOptions,
            uint samDesired,
            out IntPtr phkResult);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern int RegSetValueExW(
            IntPtr hKey,
            string lpValueName,
            uint reserved,
            uint dwType,
            string lpData,
            uint cbData);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern int RegQueryValueExW(
            IntPtr hKey,
            string lpValueName,
            IntPtr lpReserved,
            out uint lpType,
            StringBuilder lpData,
            ref uint lpcbData);

        [DllImport("advapi32.dll", SetLastError = true)]
        public static extern int RegCloseKey(IntPtr hKey);

        public static void SaveTheme(string subKey, string value)
        {
            IntPtr hKey;
            int rc = RegOpenKeyExW(HKEY_CURRENT_USER, subKey, 0, KEY_READ | KEY_SET_VALUE, out hKey);
            if (rc != 0) throw new InvalidOperationException("RegOpenKeyExW failed: " + rc);
            try
            {
                uint bytes = (uint)((value.Length + 1) * 2);
                rc = RegSetValueExW(hKey, "theme", 0, REG_SZ, value, bytes);
                if (rc != 0) throw new InvalidOperationException("RegSetValueExW failed: " + rc);
            }
            finally
            {
                RegCloseKey(hKey);
            }
        }

        public static string ReadTheme(string subKey)
        {
            IntPtr hKey;
            int rc = RegOpenKeyExW(HKEY_CURRENT_USER, subKey, 0, KEY_READ, out hKey);
            if (rc != 0) return null;
            try
            {
                uint type;
                uint size = 1024;
                StringBuilder sb = new StringBuilder(512);
                rc = RegQueryValueExW(hKey, "theme", IntPtr.Zero, out type, sb, ref size);
                if (rc != 0) return null;
                return sb.ToString();
            }
            finally
            {
                RegCloseKey(hKey);
            }
        }
    }

    static class SettingsBridge
    {
        public static void Save(string backend, string store, string value)
        {
            if (backend == "registry")
            {
                NativePrefs.SaveTheme(store, value);
                return;
            }
            string dir = Path.GetDirectoryName(store);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            File.WriteAllText(store, value, Encoding.UTF8);
        }

        public static string Load(string backend, string store)
        {
            if (backend == "registry")
            {
                return NativePrefs.ReadTheme(store);
            }
            if (!File.Exists(store)) return null;
            return File.ReadAllText(store, Encoding.UTF8);
        }
    }

    public class MainWindow
    {
        public void OnSaveClick(object sender, EventArgs args)
        {
            string backend = Environment.GetEnvironmentVariable("LA_BACKEND") ?? "text";
            string store = Environment.GetEnvironmentVariable("LA_PREFERENCE") ?? "";
            SettingsBridge.Save(backend, store, "slate");
        }
    }

    static class Program
    {
        static int Main(string[] args)
        {
            string backend = Environment.GetEnvironmentVariable("LA_BACKEND") ?? "text";
            string store = Environment.GetEnvironmentVariable("LA_PREFERENCE") ?? "";
            if (args.Length == 2 && args[0] == "set")
            {
                SettingsBridge.Save(backend, store, args[1]);
                return 0;
            }
            if (args.Length == 1 && args[0] == "get")
            {
                string val = SettingsBridge.Load(backend, store);
                if (val == null)
                {
                    Console.Error.Write("unset");
                    return 4;
                }
                Console.Out.Write(val);
                return 0;
            }
            return 2;
        }
    }
}
