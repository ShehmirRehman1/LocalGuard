using System.Reflection;
using System.Reflection.Emit;

namespace LocalGuard.Tests;

/// <summary>Reads the built programs and tells which method calls which. Screens count too, because their bindings are compiled.</summary>
internal sealed class CompiledCalls
{
    private static readonly Dictionary<short, OpCode> Codes = typeof(OpCodes).GetFields(BindingFlags.Public | BindingFlags.Static)
        .Select(f => (OpCode)f.GetValue(null)!).ToDictionary(c => c.Value);

    private readonly Dictionary<MethodBase, HashSet<MethodBase>> _calls = [];

    public CompiledCalls(params Assembly[] programs)
    {
        const BindingFlags all = BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance | BindingFlags.Static | BindingFlags.DeclaredOnly;
        foreach (var type in programs.SelectMany(p => p.GetTypes()))
        {
            foreach (var method in type.GetMethods(all).Cast<MethodBase>().Concat(type.GetConstructors(all))) _calls[method] = [.. Read(method)];
        }
    }

    public IEnumerable<MethodBase> Methods => _calls.Keys;

    /// <summary>Everything called by the methods that <paramref name="isStart"/> picks, following calls only into methods that <paramref name="follow"/> picks.</summary>
    public HashSet<MethodBase> ReachedFrom(Func<MethodBase, bool> isStart, Func<MethodBase, bool> follow)
    {
        var reached = new HashSet<MethodBase>();
        var open = new Queue<MethodBase>(_calls.Keys.Where(isStart));
        while (open.TryDequeue(out var method))
        {
            foreach (var called in _calls.GetValueOrDefault(method, []))
            {
                if (reached.Add(called) && follow(called)) open.Enqueue(called);
            }
        }

        return reached;
    }

    /// <summary>The class a person wrote: code in lambdas and async methods is compiled into hidden classes inside it.</summary>
    public static Type WrittenIn(MethodBase method)
    {
        var type = method.DeclaringType!;
        while (type.DeclaringType is { } outer) type = outer;
        return type;
    }

    private static IEnumerable<MethodBase> Read(MethodBase method)
    {
        if (method.GetMethodBody()?.GetILAsByteArray() is not { } code) yield break;
        var typeArguments = method.DeclaringType!.IsGenericType ? method.DeclaringType.GetGenericArguments() : null;
        var methodArguments = method.IsGenericMethod ? method.GetGenericArguments() : null;
        for (var at = 0; at < code.Length;)
        {
            var value = (short)code[at++];
            if (value == 0xFE) value = unchecked((short)(0xFE00 | code[at++]));
            var kind = Codes[value].OperandType;
            if (kind is OperandType.InlineMethod or OperandType.InlineTok && method.Module.ResolveMember(BitConverter.ToInt32(code, at), typeArguments, methodArguments) is MethodBase called) yield return Definition(called);
            at += kind switch
            {
                OperandType.InlineNone => 0,
                OperandType.ShortInlineBrTarget or OperandType.ShortInlineI or OperandType.ShortInlineVar => 1,
                OperandType.InlineVar => 2,
                OperandType.InlineI8 or OperandType.InlineR => 8,
                OperandType.InlineSwitch => 4 + 4 * BitConverter.ToInt32(code, at),
                _ => 4
            };
        }
    }

    private static MethodBase Definition(MethodBase method)
    {
        if (method is MethodInfo { IsGenericMethod: true } generic) method = generic.GetGenericMethodDefinition();
        return method.DeclaringType is { IsGenericType: true, IsGenericTypeDefinition: false } type
            ? type.GetGenericTypeDefinition().Module.ResolveMethod(method.MetadataToken) ?? method
            : method;
    }
}
