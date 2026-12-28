using System;
using System.Runtime.InteropServices;

class Monitor {
    [DllImport("desk", EntryPoint = "read_location", CallingConvention = CallingConvention.Cdecl)]
    static extern int ReadLocation();

    static int Main() {
        int found = ReadLocation();
        Console.WriteLine(found);
        return found == 1 ? 0 : 1;
    }
}
