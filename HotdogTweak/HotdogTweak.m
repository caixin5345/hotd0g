//
//  HotdogTweak.m
//  注入 FileHound 的顶部悬浮一键删除按钮
//

#import <UIKit/UIKit.h>
#import "HotdogShim.h"

@interface HotdogOverlayViewController : UIViewController
@end

@implementation HotdogOverlayViewController {
    UIButton *_button;
    UILabel *_statusLabel;
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = [UIColor clearColor];

    _button = [UIButton buttonWithType:UIButtonTypeSystem];
    [_button setTitle:@"🗑 删除 /var/mobile/Library/Accounts" forState:UIControlStateNormal];
    [_button setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    _button.titleLabel.font = [UIFont boldSystemFontOfSize:14];
    _button.backgroundColor = [UIColor systemRedColor];
    _button.layer.cornerRadius = 10;
    _button.clipsToBounds = YES;
    [_button addTarget:self action:@selector(onDeleteTapped) forControlEvents:UIControlEventTouchUpInside];

    _statusLabel = [UILabel new];
    _statusLabel.font = [UIFont systemFontOfSize:11];
    _statusLabel.textColor = [UIColor labelColor];
    _statusLabel.textAlignment = NSTextAlignmentCenter;
    _statusLabel.numberOfLines = 2;
    _statusLabel.text = @"点击一键删除（无需越狱）";

    [self.view addSubview:_button];
    [self.view addSubview:_statusLabel];

    _button.translatesAutoresizingMaskIntoConstraints = NO;
    _statusLabel.translatesAutoresizingMaskIntoConstraints = NO;
    UILayoutGuide *safe = self.view.safeAreaLayoutGuide;
    [NSLayoutConstraint activateConstraints:@[
        [_button.topAnchor constraintEqualToAnchor:safe.topAnchor constant:4],
        [_button.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor constant:8],
        [_button.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor constant:-8],
        [_button.heightAnchor constraintEqualToConstant:36],
        [_statusLabel.topAnchor constraintEqualToAnchor:_button.bottomAnchor constant:2],
        [_statusLabel.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor constant:8],
        [_statusLabel.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor constant:-8],
    ]];

    __weak typeof(self) ws = self;
    hd_set_status(^(NSString *msg) {
        dispatch_async(dispatch_get_main_queue(), ^{
            __strong typeof(ws) ss = ws;
            if (ss) ss->_statusLabel.text = msg;
        });
    });
    hd_set_logger(^(NSString *line) {
        // 日志走 NSLog，Xcode Console / Console.app 可见
    });
}

- (void)onDeleteTapped {
    _button.enabled = NO;
    _statusLabel.text = @"运行中…";
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSString *msg = hd_delete_accounts();
        dispatch_async(dispatch_get_main_queue(), ^{
            _button.enabled = YES;
            _statusLabel.text = msg;
        });
    });
}

@end

static UIWindow *gOverlayWindow = nil;

__attribute__((constructor))
static void HotdogTweakInit(void) {
    // 等待宿主 App 的 UI 起来后再挂悬浮条
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.2 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
        if (gOverlayWindow) return;
        CGFloat topHeight = 120.0;
        UIWindow *window = [[UIWindow alloc] initWithFrame:
                            CGRectMake(0, 0, [UIScreen mainScreen].bounds.size.width, topHeight)];
        window.windowLevel = UIWindowLevelAlert + 10;   // 悬浮在 App 之上
        window.backgroundColor = [UIColor clearColor];
        window.rootViewController = [HotdogOverlayViewController new];
        window.hidden = NO;
        [window makeKeyAndVisible];                      // 窗口外的触摸会落到下层 App
        gOverlayWindow = window;
    });

    // 预热：后台连接 + 提前扫 inode 表
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        hd_prewarm();
    });
}
