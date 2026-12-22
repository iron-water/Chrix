// SPDX-License-Identifier: GPL-2.0-or-later
namespace Chrix.G2;
internal static class Program
{
    static int Main(string[] a){try{
        if(a.Length==1&&a[0]=="check-alu"){Selftest.CheckHotAlu();return 0;}
        if(a.Length==1&&a[0]=="check-physical"){Selftest.CheckPhysical(false);Selftest.CheckPhysical(true);return 0;}
        if(a.Length==2&&a[0]=="check"){Selftest.Run(a[1],false);Selftest.Run(a[1],true);return 0;}
        if(a.Length==2&&a[0]=="corpus"){Corpus.Check(a[1],false);Corpus.Check(a[1],true);return 0;}
        return Worker.Run(a);
    }catch(Exception ex){Console.Error.WriteLine(ex);return 1;}}
}
