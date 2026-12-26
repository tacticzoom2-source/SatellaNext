#import <Foundation/Foundation.h>
#import <StoreKit/StoreKit.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <string.h>

#pragma mark - Configuration & Preferences

static NSString *const kPrefEnabled       = @"SatellaNext_Enabled";
static NSString *const kPrefSDKHooks      = @"SatellaNext_SDKHooks";
static NSString *const kPrefReceiptBypass = @"SatellaNext_ReceiptBypass";
static NSString *const kPrefShowOverlay   = @"SatellaNext_ShowOverlay";

static BOOL prefBool(NSString *key, BOOL defaultVal) {
    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
    if ([ud objectForKey:key] == nil) return defaultVal;
    return [ud boolForKey:key];
}

static void setPrefBool(NSString *key, BOOL val) {
    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
    [ud setBool:val forKey:key];
    [ud synchronize];
}

#pragma mark - Custom Target Table
// Add app-specific @objc entitlement classes & boolean getters you discover
// using the built-in Class Scanner or Ghidra/Hopper.
typedef struct {
    const char *className;
    const char *selectorName;
} CustomBoolHook;

static const CustomBoolHook kCustomBoolHooks[] = {
    // RevenueCat
    { "RCEntitlementInfo", "isActive" },
    { "RCEntitlementInfo", "willRenew" },
    // Adapty
    { "AdaptyAccessLevel", "isActive" },
    { "AdaptyProfileAccessLevel", "isActive" },
    // Qonversion
    { "QONEntitlement", "isActive" },
    // Example per-app entry (uncomment and customize):
    // { "SubscriptionManager", "isPro" },
};

#pragma mark - StoreKit 1 Hooks

static SKPaymentTransactionState (*orig_transactionState)(id, SEL) = NULL;
static NSError *(*orig_error)(id, SEL) = NULL;
static NSString *(*orig_transactionIdentifier)(id, SEL) = NULL;
static NSDate *(*orig_transactionDate)(id, SEL) = NULL;
static NSURL *(*orig_appStoreReceiptURL)(id, SEL) = NULL;
static BOOL (*orig_canMakePayments)(id, SEL) = NULL;

static const void *kFakeTxIDKey = &kFakeTxIDKey;

static BOOL isSpoofedFailure(id self) {
    if (!prefBool(kPrefEnabled, YES) || !orig_transactionState) return NO;
    SKPaymentTransactionState raw = orig_transactionState(self, @selector(transactionState));
    return (raw == SKPaymentTransactionStateFailed || raw == SKPaymentTransactionStateDeferred);
}

static SKPaymentTransactionState hook_transactionState(id self, SEL _cmd) {
    SKPaymentTransactionState state = orig_transactionState ? orig_transactionState(self, _cmd) : SKPaymentTransactionStateFailed;
    if (prefBool(kPrefEnabled, YES) &&
        (state == SKPaymentTransactionStateFailed || state == SKPaymentTransactionStateDeferred)) {
        return SKPaymentTransactionStatePurchased;
    }
    return state;
}

static NSError *hook_error(id self, SEL _cmd) {
    if (isSpoofedFailure(self)) {
        return nil;
    }
    return orig_error ? orig_error(self, _cmd) : nil;
}

static NSString *hook_transactionIdentifier(id self, SEL _cmd) {
    NSString *ident = orig_transactionIdentifier ? orig_transactionIdentifier(self, _cmd) : nil;
    if (!ident && isSpoofedFailure(self)) {
        NSString *cached = objc_getAssociatedObject(self, kFakeTxIDKey);
        if (!cached) {
            cached = [[NSUUID UUID] UUIDString];
            objc_setAssociatedObject(self, kFakeTxIDKey, cached, OBJC_ASSOCIATION_COPY_NONATOMIC);
        }
        return cached;
    }
    return ident;
}

static NSDate *hook_transactionDate(id self, SEL _cmd) {
    NSDate *date = orig_transactionDate ? orig_transactionDate(self, _cmd) : nil;
    if (!date && isSpoofedFailure(self)) {
        return [NSDate date];
    }
    return date;
}

static BOOL hook_canMakePayments(id self, SEL _cmd) {
    if (prefBool(kPrefEnabled, YES)) return YES;
    return orig_canMakePayments ? orig_canMakePayments(self, _cmd) : YES;
}

static NSURL *hook_appStoreReceiptURL(id self, SEL _cmd) {
    NSURL *url = orig_appStoreReceiptURL ? orig_appStoreReceiptURL(self, _cmd) : nil;
    if (!prefBool(kPrefReceiptBypass, NO)) return url;

    if (!url || ![[NSFileManager defaultManager] fileExistsAtPath:url.path]) {
        NSString *tmpPath = [NSTemporaryDirectory() stringByAppendingPathComponent:@"satella_receipt"];
        if (![[NSFileManager defaultManager] fileExistsAtPath:tmpPath]) {
            NSData *stub = [@"SatellaNextReceiptStub" dataUsingEncoding:NSUTF8StringEncoding];
            [stub writeToFile:tmpPath atomically:YES];
        }
        return [NSURL fileURLWithPath:tmpPath];
    }
    return url;
}

static BOOL hook_returnYESIfSDKEnabled(id self, SEL _cmd) {
    return prefBool(kPrefEnabled, YES) && prefBool(kPrefSDKHooks, YES);
}

#pragma mark - Runtime Hook Helpers

static void hookInstanceMethod(Class cls, SEL sel, IMP replacement, IMP *outOrig) {
    if (!cls) return;
    Method m = class_getInstanceMethod(cls, sel);
    if (!m) return;
    IMP prev = method_setImplementation(m, replacement);
    if (outOrig) *outOrig = prev;
}

static void hookClassMethod(Class cls, SEL sel, IMP replacement, IMP *outOrig) {
    if (!cls) return;
    Method m = class_getClassMethod(cls, sel);
    if (!m) return;
    IMP prev = method_setImplementation(m, replacement);
    if (outOrig) *outOrig = prev;
}

static NSArray<NSString *> *scanIAPClasses(void) {
    unsigned int count = 0;
    Class *classes = objc_copyClassList(&count);
    if (!classes) return @[];

    NSMutableArray<NSString *> *matches = [NSMutableArray array];
    const char *keywords[] = {
        "Entitlement", "Subscription", "RevenueCat", "Adapty",
        "Qonversion", "StoreManager", "PurchaseManager", "IAPManager"
    };
    size_t keywordCount = sizeof(keywords) / sizeof(keywords[0]);

    for (unsigned int i = 0; i < count; i++) {
        const char *name = class_getName(classes[i]);
        if (!name) continue;
        // Skip noisy Apple private prefixes
        if (strncmp(name, "NS", 2) == 0 || strncmp(name, "UI", 2) == 0 ||
            strncmp(name, "_UI", 3) == 0 || strncmp(name, "CA", 2) == 0 ||
            strncmp(name, "CF", 2) == 0) {
            continue;
        }
        for (size_t k = 0; k < keywordCount; k++) {
            if (strcasestr(name, keywords[k]) != NULL) {
                [matches addObject:[NSString stringWithUTF8String:name]];
                break;
            }
        }
    }
    free(classes);
    [matches sortUsingSelector:@selector(localizedCaseInsensitiveCompare:)];
    return matches;
}

#pragma mark - Floating Menu (iOS 15+ Scene-Safe)

static UIWindow *getActiveKeyWindow(void) {
    for (UIScene *scene in UIApplication.sharedApplication.connectedScenes) {
        if (scene.activationState != UISceneActivationStateForegroundActive) continue;
        if (![scene isKindOfClass:[UIWindowScene class]]) continue;
        UIWindowScene *windowScene = (UIWindowScene *)scene;
        for (UIWindow *window in windowScene.windows) {
            if (window.isKeyWindow) return window;
        }
        if (windowScene.windows.firstObject) return windowScene.windows.firstObject;
    }
    return nil;
}

static UIViewController *getTopViewController(UIWindow *window) {
    UIViewController *vc = window.rootViewController;
    while (vc.presentedViewController) {
        vc = vc.presentedViewController;
    }
    return vc;
}

@interface SatellaMenuController : NSObject
@property (nonatomic, strong) UIButton *floatingButton;
+ (instancetype)shared;
- (void)installOverlayIfNeeded;
@end

@implementation SatellaMenuController

+ (instancetype)shared {
    static SatellaMenuController *instance = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        instance = [[SatellaMenuController alloc] init];
    });
    return instance;
}

- (void)installOverlayIfNeeded {
    if (!prefBool(kPrefShowOverlay, YES)) return;
    if (self.floatingButton && self.floatingButton.superview) return;

    UIWindow *window = getActiveKeyWindow();
    if (!window) return;

    UIButton *btn = [UIButton buttonWithType:UIButtonTypeSystem];
    btn.frame = CGRectMake(window.bounds.size.width - 58, 120, 44, 44);
    btn.layer.cornerRadius = 22;
    btn.backgroundColor = [[UIColor systemPurpleColor] colorWithAlphaComponent:0.85];
    [btn setTitle:@"★" forState:UIControlStateNormal];
    [btn setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    btn.titleLabel.font = [UIFont boldSystemFontOfSize:20];
    btn.layer.shadowColor = [UIColor blackColor].CGColor;
    btn.layer.shadowOpacity = 0.3;
    btn.layer.shadowRadius = 4;
    btn.layer.shadowOffset = CGSizeMake(0, 2);

    [btn addTarget:self action:@selector(showMenu) forControlEvents:UIControlEventTouchUpInside];
    UIPanGestureRecognizer *pan = [[UIPanGestureRecognizer alloc] initWithTarget:self action:@selector(handlePan:)];
    [btn addGestureRecognizer:pan];

    [window addSubview:btn];
    self.floatingButton = btn;
}

- (void)handlePan:(UIPanGestureRecognizer *)pan {
    UIView *view = pan.view;
    if (!view || !view.superview) return;
    CGPoint delta = [pan translationInView:view.superview];
    view.center = CGPointMake(view.center.x + delta.x, view.center.y + delta.y);
    [pan setTranslation:CGPointZero inView:view.superview];
}

- (void)showMenu {
    UIWindow *window = getActiveKeyWindow();
    UIViewController *topVC = getTopViewController(window);
    if (!topVC) return;

    BOOL enabled = prefBool(kPrefEnabled, YES);
    BOOL sdkHooks = prefBool(kPrefSDKHooks, YES);
    BOOL receipt = prefBool(kPrefReceiptBypass, NO);

    UIAlertController *sheet = [UIAlertController alertControllerWithTitle:@"SatellaNext"
                                                                   message:@"Runtime StoreKit & SDK Controls"
                                                            preferredStyle:UIAlertControllerStyleActionSheet];

    [sheet addAction:[UIAlertAction actionWithTitle:[NSString stringWithFormat:@"Core Hook: %@", enabled ? @"ON" : @"OFF"]
                                              style:UIAlertActionStyleDefault
                                            handler:^(UIAlertAction *a) {
        setPrefBool(kPrefEnabled, !enabled);
    }]];

    [sheet addAction:[UIAlertAction actionWithTitle:[NSString stringWithFormat:@"SDK Hooks (RC/Adapty): %@", sdkHooks ? @"ON" : @"OFF"]
                                              style:UIAlertActionStyleDefault
                                            handler:^(UIAlertAction *a) {
        setPrefBool(kPrefSDKHooks, !sdkHooks);
    }]];

    [sheet addAction:[UIAlertAction actionWithTitle:[NSString stringWithFormat:@"Receipt Stub Bypass: %@", receipt ? @"ON" : @"OFF"]
                                              style:UIAlertActionStyleDefault
                                            handler:^(UIAlertAction *a) {
        setPrefBool(kPrefReceiptBypass, !receipt);
    }]];

    [sheet addAction:[UIAlertAction actionWithTitle:@"Scan Loaded IAP Classes"
                                              style:UIAlertActionStyleDefault
                                            handler:^(UIAlertAction *a) {
        [self showClassScanFrom:topVC];
    }]];

    [sheet addAction:[UIAlertAction actionWithTitle:@"Hide Button (Until Restart)"
                                              style:UIAlertActionStyleDestructive
                                            handler:^(UIAlertAction *a) {
        self.floatingButton.hidden = YES;
    }]];

    [sheet addAction:[UIAlertAction actionWithTitle:@"Close" style:UIAlertActionStyleCancel handler:nil]];

    if (sheet.popoverPresentationController) {
        sheet.popoverPresentationController.sourceView = self.floatingButton;
        sheet.popoverPresentationController.sourceRect = self.floatingButton.bounds;
    }
    [topVC presentViewController:sheet animated:YES completion:nil];
}

- (void)showClassScanFrom:(UIViewController *)topVC {
    NSArray<NSString *> *found = scanIAPClasses();
    NSString *body = found.count > 0
        ? [[found subarrayWithRange:NSMakeRange(0, MIN(found.count, (NSUInteger)25))] componentsJoinedByString:@"\n"]
        : @"No matching Obj-C IAP classes found (app likely uses pure Swift StoreKit 2).";

    UIAlertController *alert = [UIAlertController alertControllerWithTitle:[NSString stringWithFormat:@"Found %lu Classes", (unsigned long)found.count]
                                                                   message:body
                                                            preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:@"Copy List" style:UIAlertActionStyleDefault handler:^(UIAlertAction *a) {
        [UIPasteboard generalPasteboard].string = [found componentsJoinedByString:@"\n"];
    }]];
    [alert addAction:[UIAlertAction actionWithTitle:@"OK" style:UIAlertActionStyleCancel handler:nil]];
    [topVC presentViewController:alert animated:YES completion:nil];
}

@end

#pragma mark - Constructor

__attribute__((constructor))
static void initSatellaNext(void) {
    // 1. StoreKit 1 hooks
    Class txClass = objc_getClass("SKPaymentTransaction");
    hookInstanceMethod(txClass, @selector(transactionState), (IMP)hook_transactionState, (IMP *)&orig_transactionState);
    hookInstanceMethod(txClass, @selector(error), (IMP)hook_error, (IMP *)&orig_error);
    hookInstanceMethod(txClass, @selector(transactionIdentifier), (IMP)hook_transactionIdentifier, (IMP *)&orig_transactionIdentifier);
    hookInstanceMethod(txClass, @selector(transactionDate), (IMP)hook_transactionDate, (IMP *)&orig_transactionDate);

    Class queueClass = objc_getClass("SKPaymentQueue");
    hookClassMethod(queueClass, @selector(canMakePayments), (IMP)hook_canMakePayments, (IMP *)&orig_canMakePayments);

    Class bundleClass = objc_getClass("NSBundle");
    hookInstanceMethod(bundleClass, @selector(appStoreReceiptURL), (IMP)hook_appStoreReceiptURL, (IMP *)&orig_appStoreReceiptURL);

    // 2. Wrapper SDK & custom app hooks
    size_t hookCount = sizeof(kCustomBoolHooks) / sizeof(kCustomBoolHooks[0]);
    for (size_t i = 0; i < hookCount; i++) {
        Class cls = objc_getClass(kCustomBoolHooks[i].className);
        if (cls) {
            SEL sel = sel_registerName(kCustomBoolHooks[i].selectorName);
            hookInstanceMethod(cls, sel, (IMP)hook_returnYESIfSDKEnabled, NULL);
        }
    }

    // 3. Attach floating menu once the app's UI scene becomes active
    [[NSNotificationCenter defaultCenter] addObserverForName:UIApplicationDidBecomeActiveNotification
                                                      object:nil
                                                       queue:[NSOperationQueue mainQueue]
                                                  usingBlock:^(NSNotification *note) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            [[SatellaMenuController shared] installOverlayIfNeeded];
        });
    }];
}
