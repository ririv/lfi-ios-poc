#import <UIKit/UIKit.h>
#import <TargetConditionals.h>
#import "probe.h"
#include <sys/sysctl.h>
#include <sys/utsname.h>
#include <unistd.h>

@interface ProbeController : UIViewController
@property(nonatomic,strong) UITextView *logView;
@property(nonatomic,strong) NSString *logPath;
@property(nonatomic,copy) NSString *pendingProbe;
@end

@implementation ProbeController
- (void)append:(NSString *)s {
    FILE *f=fopen(self.logPath.fileSystemRepresentation,"a");
    if(f){fprintf(f,"%s\n",s.UTF8String); fflush(f); fsync(fileno(f)); fclose(f);}
    [self refresh];
}
- (void)refresh {
    self.logView.text=[NSString stringWithContentsOfFile:self.logPath encoding:NSUTF8StringEncoding error:nil]?:@"";
    if(self.logView.text.length)[self.logView scrollRangeToVisible:NSMakeRange(self.logView.text.length-1,1)];
}
- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor=[UIColor systemBackgroundColor];
    self.logPath=[NSSearchPathForDirectoriesInDomains(NSDocumentDirectory,NSUserDomainMask,YES).firstObject stringByAppendingPathComponent:@"probe.log"];
    UIScrollView *scroll=[UIScrollView new]; scroll.translatesAutoresizingMaskIntoConstraints=NO;
    UIStackView *stack=[UIStackView new]; stack.axis=UILayoutConstraintAxisVertical;stack.spacing=7;stack.translatesAutoresizingMaskIntoConstraints=NO;
    [self.view addSubview:scroll];[scroll addSubview:stack];
    UILayoutGuide *safe=self.view.safeAreaLayoutGuide;
    [NSLayoutConstraint activateConstraints:@[
        [scroll.topAnchor constraintEqualToAnchor:safe.topAnchor],
        [scroll.bottomAnchor constraintEqualToAnchor:safe.bottomAnchor],
        [scroll.leadingAnchor constraintEqualToAnchor:safe.leadingAnchor],
        [scroll.trailingAnchor constraintEqualToAnchor:safe.trailingAnchor],
        [stack.topAnchor constraintEqualToAnchor:scroll.contentLayoutGuide.topAnchor constant:12],
        [stack.bottomAnchor constraintEqualToAnchor:scroll.contentLayoutGuide.bottomAnchor constant:-12],
        [stack.leadingAnchor constraintEqualToAnchor:scroll.contentLayoutGuide.leadingAnchor constant:12],
        [stack.trailingAnchor constraintEqualToAnchor:scroll.contentLayoutGuide.trailingAnchor constant:-12],
        [stack.widthAnchor constraintEqualToAnchor:scroll.frameLayoutGuide.widthAnchor constant:-24]
    ]];
    UILabel *title=[UILabel new];title.text=@"LFI iOS — independent probes";title.font=[UIFont preferredFontForTextStyle:UIFontTextStyleTitle2];title.numberOfLines=0;[stack addArrangedSubview:title];
    NSArray<NSString *> *labels = @[
        @"Signed framework (baseline)", @"VM reservation / alignment",
        @"Small Mach-O layout", @"4 GiB Mach-O + guards",
        @"4 GiB Mach-O (plain)", @"4 × 1 GiB Mach-O chunks",
        @"Almost 4 GiB single segment", @"Mach-O layout just below 4 GiB",
        @"Signed Mach-O page alias (execute)",
        @"Dual-instance signed-page alias (execute)",
        @"Share persistent log", @"Share fixture build report"
    ];
    [labels enumerateObjectsUsingBlock:^(NSString *label,NSUInteger idx,BOOL *stop){
        UIButton *b=[UIButton buttonWithType:UIButtonTypeSystem];[b setTitle:label forState:UIControlStateNormal];b.tag=idx;
        b.contentHorizontalAlignment=UIControlContentHorizontalAlignmentLeading; b.titleLabel.numberOfLines=0;
        [b addTarget:self action:@selector(button:) forControlEvents:UIControlEventTouchUpInside];[stack addArrangedSubview:b];
    }];
    self.logView=[UITextView new];self.logView.editable=NO;self.logView.font=[UIFont monospacedSystemFontOfSize:11 weight:UIFontWeightRegular];
    [self.logView.heightAnchor constraintEqualToConstant:380].active=YES;[stack addArrangedSubview:self.logView];
    NSDictionary<NSString *, NSString *> *environment = NSProcessInfo.processInfo.environment;
    self.pendingProbe = environment[@"LFI_DEVICE_PROBE"];
    struct utsname u; uname(&u);
    [self append:[NSString stringWithFormat:@"\nSESSION %@ OS=%@ machine=%s simulator=%d page=%d",NSDate.date,UIDevice.currentDevice.systemVersion,u.machine,TARGET_OS_SIMULATOR,getpagesize()]];
}
- (void)viewDidAppear:(BOOL)animated {
    [super viewDidAppear:animated];

    NSString *probe = self.pendingProbe;
    self.pendingProbe = nil;
    if (probe == nil) return;

    struct kinfo_proc process = {0};
    int mib[] = {CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()};
    size_t size = sizeof(process);
    if (sysctl(mib, 4, &process, &size, NULL, 0) != 0 || size != sizeof(process)) {
        [self append:@"DEVICE_PROBE_ABORT debugger state unavailable"];
        return;
    }
    BOOL traced = (process.kp_proc.p_flag & P_TRACED) != 0;
    [self append:[NSString stringWithFormat:@"DEVICE_PROBE %@ traced=%@",
                  probe, traced ? @"yes" : @"no"]];
    if (traced) return;

    if ([probe isEqualToString:@"layout"]) {
        for (NSInteger tag = 0; tag < 8; tag++) [self run:tag];
    } else if ([probe isEqualToString:@"alias"]) {
        [self run:8];
    } else if ([probe isEqualToString:@"dual"]) {
        [self run:9];
    } else if ([probe isEqualToString:@"diag"]) {
        FILE *out = fopen(self.logPath.fileSystemRepresentation, "a");
        if (!out) return;
        NSString *variant = NSProcessInfo.processInfo.environment[@"LFI_DIAG"] ?: @"";
        probe_vm_diag(out, variant.UTF8String);
        fclose(out);
        [self refresh];
    } else if ([probe isEqualToString:@"file"] || [probe isEqualToString:@"copy"] ||
               [probe isEqualToString:@"file-exec"] || [probe isEqualToString:@"copy-exec"]) {
        FILE *out = fopen(self.logPath.fileSystemRepresentation, "a");
        if (!out) return;
        NSString *elf = [NSBundle.mainBundle pathForResource:@"return42" ofType:@"elf"];
        if (!elf) {
            fprintf(out, "ELF resource missing\n");
        } else {
            probe_elf(out, elf.fileSystemRepresentation,
                      [probe hasPrefix:@"copy"], [probe hasSuffix:@"-exec"]);
        }
        fclose(out);
        [self refresh];
    } else if ([probe isEqualToString:@"alias-compact"] ||
               [probe isEqualToString:@"alias-aligned"]) {
        FILE *out = fopen(self.logPath.fileSystemRepresentation, "a");
        if (!out) return;
        const char *frameworks = NSBundle.mainBundle.privateFrameworksPath.fileSystemRepresentation;
        if ([probe isEqualToString:@"alias-compact"]) {
            probe_signed_alias_compact(out, frameworks);
        } else {
            probe_signed_alias_aligned(out, frameworks);
        }
        fclose(out);
        [self refresh];
    } else {
        [self append:@"DEVICE_PROBE_ABORT unrecognized probe"];
        return;
    }
    [self append:[NSString stringWithFormat:@"DEVICE_PROBE_DONE %@", probe]];
}
- (void)share:(NSURL *)url source:(UIButton *)b {
    if(!url || ![[NSFileManager defaultManager] fileExistsAtPath:url.path])return;
    UIActivityViewController *vc=[[UIActivityViewController alloc] initWithActivityItems:@[url] applicationActivities:nil];
    vc.popoverPresentationController.sourceView=b;vc.popoverPresentationController.sourceRect=b.bounds;
    [self presentViewController:vc animated:YES completion:nil];
}
- (void)button:(UIButton *)b {
    if(b.tag==10){[self share:[NSURL fileURLWithPath:self.logPath] source:b];return;}
    if(b.tag==11){[self share:[NSBundle.mainBundle URLForResource:@"fixture-build" withExtension:@"log"] source:b];return;}
    if(b.tag==8 || b.tag==9){
        UIAlertController *a=[UIAlertController alertControllerWithTitle:@"Run execution probe?" message:@"This may terminate the test app. The log is saved first; relaunch to inspect it." preferredStyle:UIAlertControllerStyleAlert];
        [a addAction:[UIAlertAction actionWithTitle:@"Cancel" style:UIAlertActionStyleCancel handler:nil]];
        [a addAction:[UIAlertAction actionWithTitle:@"Run" style:UIAlertActionStyleDefault handler:^(UIAlertAction *action){[self run:b.tag];}]];
        [self presentViewController:a animated:YES completion:nil];return;
    }
    [self run:b.tag];
}
- (void)run:(NSInteger)tag {
    FILE *out=fopen(self.logPath.fileSystemRepresentation,"a");
    if(!out)return;
    const char *fw=NSBundle.mainBundle.privateFrameworksPath.fileSystemRepresentation;
    switch(tag){
        case 0:probe_framework(out,fw,"Baseline");break;
        case 1:probe_vm(out);break;
        case 2:probe_framework(out,fw,"LayoutSmall");break;
        case 3:probe_framework(out,fw,"Layout4G");break;
        case 4:probe_framework(out,fw,"Layout4GPlain");break;
        case 5:probe_framework(out,fw,"LayoutChunks");break;
        case 6:probe_framework(out,fw,"LayoutAlmost4G");break;
        case 7:probe_framework(out,fw,"LayoutFit4G");break;
        case 8:probe_signed_alias(out,fw);break;
        case 9:probe_signed_alias_dual(out,fw);break;
    }
    fclose(out);[self refresh];
}
@end
@interface AppDelegate:UIResponder<UIApplicationDelegate>
@property(nonatomic,strong) UIWindow *window;
@end
@implementation AppDelegate
- (BOOL)application:(UIApplication *)application didFinishLaunchingWithOptions:(NSDictionary *)options {
    self.window=[[UIWindow alloc] initWithFrame:UIScreen.mainScreen.bounds];
    self.window.rootViewController=[ProbeController new];[self.window makeKeyAndVisible];return YES;
}
@end
int main(int argc,char **argv){@autoreleasepool{return UIApplicationMain(argc,argv,nil,NSStringFromClass(AppDelegate.class));}}
