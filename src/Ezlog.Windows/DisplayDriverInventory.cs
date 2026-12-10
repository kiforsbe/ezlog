using System.Runtime.InteropServices;
using Microsoft.CSharp.RuntimeBinder;

namespace Ezlog.Windows;

public sealed record DisplayDriver(string Device, string? Version);

public static class DisplayDriverInventory
{
    public static IReadOnlyList<DisplayDriver> Read()
    {
        object? locator = null;
        object? service = null;
        object? results = null;
        try
        {
            var type = Type.GetTypeFromProgID("WbemScripting.SWbemLocator");
            if (type is null || Activator.CreateInstance(type) is not { } instance)
                return [];
            locator = instance;
            service = ((dynamic)locator).ConnectServer(".", @"root\cimv2");
            results = ((dynamic)service).ExecQuery(
                "SELECT Name, DriverVersion FROM Win32_VideoController", "WQL", 0);
            var drivers = new List<DisplayDriver>();
            foreach (object adapter in (dynamic)results)
            {
                try
                {
                    if (ReadProperty(adapter, "Name") is { Length: > 0 } name)
                        drivers.Add(new(name, ReadProperty(adapter, "DriverVersion")));
                }
                finally
                {
                    Release(adapter);
                }
            }
            return drivers.Distinct().OrderBy(driver => driver.Device, StringComparer.CurrentCultureIgnoreCase).ToArray();
        }
        catch (Exception error) when (error is COMException or RuntimeBinderException or UnauthorizedAccessException)
        {
            return [];
        }
        finally
        {
            Release(results);
            Release(service);
            Release(locator);
        }
    }

    private static string? ReadProperty(object adapter, string name)
    {
        object properties = ((dynamic)adapter).Properties_;
        object? property = null;
        try
        {
            property = ((dynamic)properties).Item(name, 0);
            return (string?)((dynamic)property).Value;
        }
        finally
        {
            Release(property);
            Release(properties);
        }
    }

    private static void Release(object? value)
    {
        if (value is not null && Marshal.IsComObject(value))
            Marshal.ReleaseComObject(value);
    }
}
