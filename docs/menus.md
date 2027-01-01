# Live command discovery

Run `linux-anything proof menus --pid PID --json` in the application's desktop session. Win32 reads standard menu handles and command IDs. Linux uses the session accessibility bus and Python GI bindings for AT-SPI. This read-only snapshot keeps duplicate labels, positions, enabled and checked state, and available key bindings. Window and position indices refer to this snapshot only.

Compare paths before and after loading an extension to find runtime registrations missing from `surface`. Review the results against the live application. Custom-painted or unopened lazy menus can be absent. Exit 3 means no accessible menus were found. No command is activated or granted coverage by discovery.
