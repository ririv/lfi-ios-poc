#import <UIKit/UIKit.h>
#import <TargetConditionals.h>
#import "probe.h"
#include <sys/utsname.h>
#include <unistd.h>

@interface ProbeController : UIViewController
@property(nonatomic,strong) UITextView *logView;
@property(nonatomic,strong) NSString *logPath;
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
    UILabel *note=[UILabel new];note.text=@"Run mapping tests first. The last three tests may terminate the app; relaunch to recover the persistent log. On device, launch from Home Screen with Xcode debugger detached.";note.numberOfLines=0;note.font=[UIFont preferredFontForTextStyle:UIFontTextStyleFootnote];[stack addArrangedSubview:note];
    NSArray<NSString *> *labels=@[@"1. Signed framework (baseline)",@"2. VM reservation / alignment",@"3. Small Mach-O layout",@"4. 4 GiB Mach-O + guards",@"5. 4 GiB Mach-O (plain)",@"6. 4 × 1 GiB Mach-O chunks",@"7. Almost 4 GiB single segment",@"8. Mach-O layout just below 4 GiB",@"9. ELF file-backed RX (map only)",@"10. ELF anonymous RW → RX (map only)",@"11. ELF file-backed RX (execute)",@"12. ELF anonymous RX (execute)",@"13. Signed Mach-O page alias (execute)",@"Share persistent log",@"Share fixture build report"];
    [labels enumerateObjectsUsingBlock:^(NSString *label,NSUInteger idx,BOOL *stop){
        UIButton *b=[UIButton buttonWithType:UIButtonTypeSystem];[b setTitle:label forState:UIControlStateNormal];b.tag=idx;
        b.contentHorizontalAlignment=UIControlContentHorizontalAlignmentLeading; b.titleLabel.numberOfLines=0;
        [b addTarget:self action:@selector(button:) forControlEvents:UIControlEventTouchUpInside];[stack addArrangedSubview:b];
    }];
    self.logView=[UITextView new];self.logView.editable=NO;self.logView.font=[UIFont monospacedSystemFontOfSize:11 weight:UIFontWeightRegular];
    [self.logView.heightAnchor constraintEqualToConstant:380].active=YES;[stack addArrangedSubview:self.logView];
    struct utsname u; uname(&u);
    [self append:[NSString stringWithFormat:@"\nSESSION %@ OS=%@ machine=%s simulator=%d page=%d",NSDate.date,UIDevice.currentDevice.systemVersion,u.machine,TARGET_OS_SIMULATOR,getpagesize()]];
}
- (void)share:(NSURL *)url source:(UIButton *)b {
    if(!url || ![[NSFileManager defaultManager] fileExistsAtPath:url.path])return;
    UIActivityViewController *vc=[[UIActivityViewController alloc] initWithActivityItems:@[url] applicationActivities:nil];
    vc.popoverPresentationController.sourceView=b;vc.popoverPresentationController.sourceRect=b.bounds;
    [self presentViewController:vc animated:YES completion:nil];
}
- (void)button:(UIButton *)b {
    if(b.tag==13){[self share:[NSURL fileURLWithPath:self.logPath] source:b];return;}
    if(b.tag==14){[self share:[NSBundle.mainBundle URLForResource:@"fixture-build" withExtension:@"log"] source:b];return;}
    if(b.tag==10 || b.tag==11 || b.tag==12){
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
    NSString *elf=[NSBundle.mainBundle pathForResource:@"return42" ofType:@"elf"];
    switch(tag){
        case 0:probe_framework(out,fw,"Baseline");break;
        case 1:probe_vm(out);break;
        case 2:probe_framework(out,fw,"LayoutSmall");break;
        case 3:probe_framework(out,fw,"Layout4G");break;
        case 4:probe_framework(out,fw,"Layout4GPlain");break;
        case 5:probe_framework(out,fw,"LayoutChunks");break;
        case 6:probe_framework(out,fw,"LayoutAlmost4G");break;
        case 7:probe_framework(out,fw,"LayoutFit4G");break;
        case 12:probe_signed_alias(out,fw);break;
        case 8:case 9:case 10:case 11:
            if(elf)probe_elf(out,elf.fileSystemRepresentation,tag==9||tag==11,tag>=10);
            else fprintf(out,"ELF resource missing\n");break;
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
