// ModsKey.m — cổng nhập key cho IPA (tiêm dylib). Kết nối api.php của hệ thống key.
// Build: xem build.sh / .github/workflows/build-dylib.yml
#import <UIKit/UIKit.h>
#import <Foundation/Foundation.h>
#import <CommonCrypto/CommonCryptor.h>
#import <Network/Network.h>
#include <sys/utsname.h>

// ---- cấu hình: server sẽ ghi đè vùng này khi bạn up IPA trong admin ----
// KHÔNG đổi chuỗi "MODSFFCFG1|" và kích thước 1024.
__attribute__((used)) static volatile char kCfg[1024] = "MODSFFCFG1|";
// cấu hình dự phòng nếu bạn tự build bằng tay (đổi 3 dòng dưới)
#define DEF_API   @"https://modsff.fwh.is/api.php"
#define DEF_PAGE  @""
#define DEF_TOKEN @""

@class MKVC;
static MKVC *gVC; static UIWindow *gWin;
static NSString *gAPI, *gPage, *gToken, *gDev, *gCookie, *gKey;
static NSDictionary *gInfo;           // model, iOS, tên máy, bundle -> admin xem trong tab Thiết bị
static BOOL gVerified, gNetDown;     // đã xác thực / đang mất mạng
static int gBad;                      // số lần beat lỗi liên tiếp
static void MKKick(NSString *title, NSString *msg, BOOL maint);
static void MKBeat(void);

#pragma mark - Hex / AES (vượt anti-bot của InfinityFree)
static NSData *MKHex(NSString *s){
  NSMutableData *d = [NSMutableData data];
  for(NSUInteger i = 0; i + 1 < s.length; i += 2){
    unsigned v = 0; [[NSScanner scannerWithString:[s substringWithRange:NSMakeRange(i, 2)]] scanHexInt:&v];
    uint8_t b = (uint8_t)v; [d appendBytes:&b length:1];
  }
  return d;
}
// host free (InfinityFree) trả trang thử thách JS: AES-128-CBC giải mã ra cookie __test
static NSString *MKSolve(NSString *html){
  NSRegularExpression *re = [NSRegularExpression regularExpressionWithPattern:@"toNumbers\\(\"([0-9a-fA-F]+)\"\\)" options:0 error:nil];
  NSArray *m = [re matchesInString:html options:0 range:NSMakeRange(0, html.length)];
  if(m.count < 3) return nil;
  NSData *k = MKHex([html substringWithRange:[m[0] rangeAtIndex:1]]);
  NSData *iv = MKHex([html substringWithRange:[m[1] rangeAtIndex:1]]);
  NSData *c = MKHex([html substringWithRange:[m[2] rangeAtIndex:1]]);
  if(k.length != 16 || iv.length != 16 || c.length == 0 || c.length % 16) return nil;
  NSMutableData *out = [NSMutableData dataWithLength:c.length + 16]; size_t n = 0;
  CCCryptorStatus st = CCCrypt(kCCDecrypt, kCCAlgorithmAES128, 0, k.bytes, 16, iv.bytes, c.bytes, c.length, out.mutableBytes, out.length, &n);
  if(st != kCCSuccess) return nil;
  NSMutableString *hex = [NSMutableString string];
  const uint8_t *p = out.bytes; for(size_t i = 0; i < n; i++) [hex appendFormat:@"%02x", p[i]];
  return hex;
}

#pragma mark - Network
static void MKPost(NSDictionary *params, int tries, void (^cb)(NSDictionary *, NSString *)){
  NSURLComponents *q = [NSURLComponents new];
  NSMutableArray *items = [NSMutableArray array];
  for(NSString *k in params) [items addObject:[NSURLQueryItem queryItemWithName:k value:params[k]]];
  q.queryItems = items;
  NSString *url = gCookie ? [gAPI stringByAppendingString:([gAPI containsString:@"?"] ? @"&i=1" : @"?i=1")] : gAPI;
  NSMutableURLRequest *r = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:url] cachePolicy:NSURLRequestReloadIgnoringLocalCacheData timeoutInterval:20];
  r.HTTPMethod = @"POST";
  r.HTTPBody = [q.percentEncodedQuery dataUsingEncoding:NSUTF8StringEncoding];
  [r setValue:@"application/x-www-form-urlencoded" forHTTPHeaderField:@"Content-Type"];
  [r setValue:@"Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1" forHTTPHeaderField:@"User-Agent"];
  if(gCookie){ [r setValue:[@"__test=" stringByAppendingString:gCookie] forHTTPHeaderField:@"Cookie"]; }
  r.HTTPShouldHandleCookies = NO;
  [[[NSURLSession sharedSession] dataTaskWithRequest:r completionHandler:^(NSData *d, NSURLResponse *resp, NSError *e){
    dispatch_async(dispatch_get_main_queue(), ^{
      if(e || !d){ cb(nil, @"Không kết nối được server"); return; }
      id j = [NSJSONSerialization JSONObjectWithData:d options:0 error:nil];
      if([j isKindOfClass:[NSDictionary class]]){ cb(j, nil); return; }
      NSString *html = [[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding] ?: @"";
      NSString *ck = tries > 0 ? MKSolve(html) : nil;
      if(ck){ gCookie = ck; MKPost(params, tries - 1, cb); return; }
      cb(nil, [NSString stringWithFormat:@"Server trả dữ liệu lỗi (HTTP %ld)", (long)[(NSHTTPURLResponse *)resp statusCode]]);
    });
  }] resume];
}
static void MKCall(NSString *a, NSDictionary *extra, void (^cb)(NSDictionary *, NSString *)){
  NSMutableDictionary *p = [@{@"a":a, @"page":gPage, @"token":gToken, @"device":gDev} mutableCopy];
  [p addEntriesFromDictionary:gInfo ?: @{}];
  [p addEntriesFromDictionary:extra ?: @{}];
  MKPost(p, 1, cb);
}

#pragma mark - UI
static UIColor *MKColor(NSString *hex, UIColor *def){
  if(![hex isKindOfClass:[NSString class]] || hex.length != 7) return def;
  unsigned v = 0; [[NSScanner scannerWithString:[hex substringFromIndex:1]] scanHexInt:&v];
  return [UIColor colorWithRed:((v >> 16) & 255) / 255. green:((v >> 8) & 255) / 255. blue:(v & 255) / 255. alpha:1];
}

@interface MKVC : UIViewController <UITextFieldDelegate>
@property (nonatomic, strong) UIWindow *win;
@property (nonatomic, strong) CAGradientLayer *glow;
@property (nonatomic, strong) UILabel *titleL, *bodyL, *noteL, *errL;
@property (nonatomic, strong) UITextField *field;
@property (nonatomic, strong) UIButton *btn, *uidB;
@property (nonatomic, strong) UIActivityIndicatorView *spin;
@property (nonatomic, strong) UIStackView *stack;
@property (nonatomic, copy) NSString *mode; // entry | ok | maint | err
@property (nonatomic, copy) NSDictionary *initCfg;
@end

@implementation MKVC
- (void)viewDidLoad{
  [super viewDidLoad];
  self.view.backgroundColor = [UIColor colorWithWhite:0.075 alpha:1];
  self.glow = [CAGradientLayer layer];
  self.glow.type = kCAGradientLayerRadial;
  self.glow.startPoint = CGPointMake(0.5, 0.45); self.glow.endPoint = CGPointMake(1.1, 1.0);
  [self.view.layer addSublayer:self.glow];
  [self setGlowColor:[UIColor colorWithRed:.55 green:.1 blue:.1 alpha:1]];

  self.titleL = [UILabel new]; self.titleL.font = [UIFont systemFontOfSize:34 weight:UIFontWeightBold];
  self.bodyL = [UILabel new]; self.bodyL.numberOfLines = 0;
  self.errL = [UILabel new]; self.errL.numberOfLines = 0; self.errL.font = [UIFont systemFontOfSize:15 weight:UIFontWeightSemibold]; self.errL.textColor = [UIColor colorWithRed:1 green:.42 blue:.37 alpha:1];
  self.noteL = [UILabel new]; self.noteL.numberOfLines = 0; self.noteL.font = [UIFont systemFontOfSize:12]; self.noteL.textColor = [UIColor colorWithWhite:1 alpha:.55];
  for(UILabel *l in @[self.titleL, self.bodyL, self.errL, self.noteL]){ l.textAlignment = NSTextAlignmentCenter; if(l != self.errL && l != self.noteL && l != self.bodyL) l.textColor = UIColor.whiteColor; }

  self.field = [UITextField new];
  self.field.delegate = self; self.field.textAlignment = NSTextAlignmentCenter;
  self.field.textColor = UIColor.whiteColor; self.field.font = [UIFont monospacedSystemFontOfSize:18 weight:UIFontWeightSemibold];
  self.field.backgroundColor = [UIColor colorWithWhite:1 alpha:.09]; self.field.layer.cornerRadius = 12;
  self.field.autocapitalizationType = UITextAutocapitalizationTypeAllCharacters; self.field.autocorrectionType = UITextAutocorrectionTypeNo;
  self.field.returnKeyType = UIReturnKeyGo; self.field.keyboardAppearance = UIKeyboardAppearanceDark;
  [self.field.heightAnchor constraintEqualToConstant:50].active = YES;

  self.btn = [UIButton buttonWithType:UIButtonTypeSystem];
  self.btn.titleLabel.font = [UIFont systemFontOfSize:22 weight:UIFontWeightBold];
  self.btn.titleLabel.numberOfLines = 0; self.btn.titleLabel.textAlignment = NSTextAlignmentCenter;
  [self.btn setTitleColor:[UIColor colorWithRed:.04 green:.52 blue:1 alpha:1] forState:UIControlStateNormal];
  [self.btn addTarget:self action:@selector(tapped) forControlEvents:UIControlEventTouchUpInside];

  self.spin = [UIActivityIndicatorView new]; self.spin.color = UIColor.whiteColor; self.spin.hidesWhenStopped = YES;

  self.uidB = [UIButton buttonWithType:UIButtonTypeSystem];
  self.uidB.titleLabel.font = [UIFont monospacedSystemFontOfSize:11 weight:UIFontWeightMedium];
  [self.uidB setTitleColor:[UIColor colorWithWhite:1 alpha:.45] forState:UIControlStateNormal];
  [self.uidB setTitle:[NSString stringWithFormat:@"UID: %@  ⧉", gDev] forState:UIControlStateNormal];
  [self.uidB addTarget:self action:@selector(copyUID) forControlEvents:UIControlEventTouchUpInside];
  self.stack = [[UIStackView alloc] initWithArrangedSubviews:@[self.titleL, self.bodyL, self.field, self.errL, self.spin, self.btn, self.noteL, self.uidB]];
  self.stack.axis = UILayoutConstraintAxisVertical; self.stack.spacing = 14; self.stack.alignment = UIStackViewAlignmentFill;
  [self.stack setCustomSpacing:22 afterView:self.bodyL]; [self.stack setCustomSpacing:26 afterView:self.noteL];
  self.stack.translatesAutoresizingMaskIntoConstraints = NO;
  [self.view addSubview:self.stack];
  UILayoutGuide *g = self.view.safeAreaLayoutGuide;
  [NSLayoutConstraint activateConstraints:@[
    [self.stack.centerYAnchor constraintEqualToAnchor:g.centerYAnchor],
    [self.stack.centerXAnchor constraintEqualToAnchor:g.centerXAnchor],
    [self.stack.widthAnchor constraintLessThanOrEqualToConstant:420],
    [self.stack.leadingAnchor constraintGreaterThanOrEqualToAnchor:g.leadingAnchor constant:24],
    [self.stack.trailingAnchor constraintLessThanOrEqualToAnchor:g.trailingAnchor constant:-24],
  ]];
  NSLayoutConstraint *w = [self.stack.widthAnchor constraintEqualToAnchor:g.widthAnchor constant:-48]; w.priority = 750; w.active = YES;
  UITapGestureRecognizer *t = [[UITapGestureRecognizer alloc] initWithTarget:self.view action:@selector(endEditing:)]; t.cancelsTouchesInView = NO;
  [self.view addGestureRecognizer:t];
}
- (void)copyUID{
  UIPasteboard.generalPasteboard.string = gDev;
  [self.uidB setTitle:@"Đã sao chép UID ✓" forState:UIControlStateNormal];
  dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 1.5 * NSEC_PER_SEC), dispatch_get_main_queue(), ^{ [self.uidB setTitle:[NSString stringWithFormat:@"UID: %@  ⧉", gDev] forState:UIControlStateNormal]; });
}
- (void)viewDidLayoutSubviews{ [super viewDidLayoutSubviews]; self.glow.frame = self.view.bounds; }
- (void)setGlowColor:(UIColor *)c{
  self.glow.colors = @[(id)[c colorWithAlphaComponent:.85].CGColor, (id)[c colorWithAlphaComponent:.0].CGColor];
}
- (UIStatusBarStyle)preferredStatusBarStyle{ return UIStatusBarStyleLightContent; }

// "Nhãn: giá trị" -> nhãn đậm; dòng không có ':' -> đậm
- (NSAttributedString *)rich:(NSString *)t{
  NSMutableAttributedString *o = [NSMutableAttributedString new];
  NSMutableParagraphStyle *ps = [NSMutableParagraphStyle new]; ps.alignment = NSTextAlignmentCenter; ps.lineSpacing = 3;
  UIFont *b = [UIFont systemFontOfSize:22 weight:UIFontWeightSemibold], *r = [UIFont systemFontOfSize:22 weight:UIFontWeightRegular];
  NSArray *ls = [t componentsSeparatedByString:@"\n"];
  for(NSUInteger i = 0; i < ls.count; i++){
    NSString *l = ls[i]; NSRange c = [l rangeOfString:@": "];
    NSDictionary *ab = @{NSFontAttributeName:b, NSForegroundColorAttributeName:UIColor.whiteColor, NSParagraphStyleAttributeName:ps};
    NSDictionary *ar = @{NSFontAttributeName:r, NSForegroundColorAttributeName:UIColor.whiteColor, NSParagraphStyleAttributeName:ps};
    if(c.location != NSNotFound){
      [o appendAttributedString:[[NSAttributedString alloc] initWithString:[l substringToIndex:c.location + 2] attributes:ab]];
      [o appendAttributedString:[[NSAttributedString alloc] initWithString:[l substringFromIndex:c.location + 2] attributes:ar]];
    } else [o appendAttributedString:[[NSAttributedString alloc] initWithString:l attributes:ab]];
    if(i + 1 < ls.count) [o appendAttributedString:[[NSAttributedString alloc] initWithString:@"\n" attributes:ab]];
  }
  return o;
}
- (void)showTitle:(NSString *)t body:(NSString *)b field:(BOOL)f btn:(NSString *)bt note:(NSString *)n{
  self.titleL.text = t; self.titleL.hidden = !t.length;
  self.bodyL.attributedText = b.length ? [self rich:b] : nil; self.bodyL.hidden = !b.length;
  self.field.hidden = !f; self.errL.text = nil; self.errL.hidden = YES;
  [self.btn setTitle:bt forState:UIControlStateNormal]; self.btn.hidden = !bt.length; self.btn.enabled = YES;
  self.noteL.text = n; self.noteL.hidden = !n.length; [self.spin stopAnimating];
}
- (void)showError:(NSString *)m{ self.errL.text = m; self.errL.hidden = NO; [self.spin stopAnimating]; self.btn.enabled = YES; self.btn.hidden = NO; }
- (void)busy{ self.errL.hidden = YES; self.btn.hidden = YES; [self.spin startAnimating]; [self.view endEditing:YES]; }

- (void)start{
  [self showTitle:@"" body:nil field:NO btn:nil note:nil]; [self busy];
  MKCall(@"init", nil, ^(NSDictionary *d, NSString *err){
    if(!d){ [self failRetry:err]; return; }
    if([d[@"maint"] boolValue]){ [self maint:d]; return; }
    if(![d[@"ok"] boolValue]){ [self failRetry:d[@"msg"] ?: @"Lỗi server"]; return; }
    self.initCfg = d;
    [self setGlowColor:MKColor(d[@"glow"], [UIColor colorWithRed:.55 green:.1 blue:.1 alpha:1])];
    NSString *saved = [[NSUserDefaults standardUserDefaults] stringForKey:[@"mk_key_" stringByAppendingString:gPage]];
    if(saved.length){ [self verify:saved auto:YES]; } else [self entry];
  });
}
- (void)entry{
  NSDictionary *d = self.initCfg; self.mode = @"entry";
  [self showTitle:d[@"entry_title"] body:d[@"entry_sub"] field:YES btn:d[@"btn"] note:d[@"notice"]];
  self.bodyL.attributedText = nil; self.bodyL.text = d[@"entry_sub"]; self.bodyL.font = [UIFont systemFontOfSize:17]; self.bodyL.textColor = [UIColor colorWithWhite:1 alpha:.75];
  self.field.attributedPlaceholder = [[NSAttributedString alloc] initWithString:d[@"ph"] ?: @"" attributes:@{NSForegroundColorAttributeName:[UIColor colorWithWhite:1 alpha:.35]}];
  self.bodyL.hidden = ![d[@"entry_sub"] length];
}
- (void)maint:(NSDictionary *)d{
  self.mode = @"maint";
  [self showTitle:d[@"title"] ?: @"BẢO TRÌ" body:d[@"msg"] field:NO btn:@"Thử lại" note:nil];
  self.bodyL.attributedText = nil; self.bodyL.text = d[@"msg"]; self.bodyL.font = [UIFont systemFontOfSize:18]; self.bodyL.textColor = UIColor.whiteColor;
}
- (void)failRetry:(NSString *)m{
  self.mode = @"err"; [self showTitle:@"Lỗi kết nối" body:nil field:NO btn:@"Thử lại" note:nil]; [self showError:m];
}
- (void)verify:(NSString *)key auto:(BOOL)au{
  [self busy];
  MKCall(@"app", @{@"key":key}, ^(NSDictionary *d, NSString *err){
    if(!d){ [self failRetry:err]; return; }
    if([d[@"maint"] boolValue]){ [self maint:d]; return; }
    if(![d[@"ok"] boolValue]){
      [[NSUserDefaults standardUserDefaults] removeObjectForKey:[@"mk_key_" stringByAppendingString:gPage]];
      [self entry]; [self showError:d[@"msg"] ?: @"Key không hợp lệ"];
      if(au) self.field.text = nil; else self.field.text = key;
      return;
    }
    [[NSUserDefaults standardUserDefaults] setObject:key forKey:[@"mk_key_" stringByAppendingString:gPage]];
    gKey = key; gVerified = YES; gBad = 0;
    self.mode = @"ok";
    [self showTitle:d[@"title"] body:d[@"body"] field:NO btn:d[@"btn"] note:nil];
    self.bodyL.font = [UIFont systemFontOfSize:22]; 
    MKStartGuard();
    int auto_ = [d[@"auto"] intValue];
    if(auto_ > 0) dispatch_after(dispatch_time(DISPATCH_TIME_NOW, auto_ * NSEC_PER_SEC), dispatch_get_main_queue(), ^{ [self done]; });
  });
}
- (void)tapped{
  if([self.mode isEqualToString:@"entry"]){
    NSString *k = [[self.field.text stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet] uppercaseString];
    if(!k.length){ [self showError:@"Hãy nhập key"]; return; }
    [self verify:k auto:NO];
  } else if([self.mode isEqualToString:@"ok"]) [self done];
  else if([self.mode isEqualToString:@"kick"]){ if(gKey.length){ [self busy]; MKBeat(); } else [self start]; }
  else [self start];
}
- (BOOL)textFieldShouldReturn:(UITextField *)f{ [self tapped]; return NO; }
- (void)done{
  if(!self.win) return;
  UIWindow *w = self.win; self.win = nil; gWin = nil; gVC = nil;
  [UIView animateWithDuration:.25 animations:^{ w.alpha = 0; } completion:^(BOOL f){ w.hidden = YES; }];
}
- (void)kick:(NSString *)t msg:(NSString *)m maint:(BOOL)mt{
  self.mode = @"kick";
  [self showTitle:t body:nil field:NO btn:@"Thử lại" note:nil];
  if(mt){ self.bodyL.attributedText = nil; self.bodyL.text = m; self.bodyL.font = [UIFont systemFontOfSize:18]; self.bodyL.textColor = UIColor.whiteColor; self.bodyL.hidden = NO; }
  else [self showError:m];
}
@end

#pragma mark - Khởi động
static BOOL gShown;
static nw_path_monitor_t gMon; static NSTimer *gTimer;

static void MKPresent(void){
  if(gWin) return;
  UIWindowScene *sc = nil;
  for(UIScene *s in UIApplication.sharedApplication.connectedScenes)
    if([s isKindOfClass:[UIWindowScene class]] && s.activationState == UISceneActivationStateForegroundActive){ sc = (UIWindowScene *)s; break; }
  gWin = sc ? [[UIWindow alloc] initWithWindowScene:sc] : [[UIWindow alloc] initWithFrame:UIScreen.mainScreen.bounds];
  gWin.windowLevel = UIWindowLevelAlert + 1000;
  gVC = [MKVC new]; gVC.win = gWin; gWin.rootViewController = gVC;
  gWin.alpha = 1; [gWin makeKeyAndVisible];
}
static void MKShow(void){
  if(gShown) return; gShown = YES;
  MKPresent(); [gVC start];
}
// đá người dùng ra khỏi app: hiện lại popup chặn (mất mạng / key hết hạn / bị cấm / bảo trì)
static void MKKick(NSString *title, NSString *msg, BOOL maint){
  gVerified = NO;
  MKPresent(); gWin.alpha = 1;
  [gVC kick:title msg:msg maint:maint];
}
// kiểm tra định kỳ với server; lỗi mạng 2 lần liên tiếp (hoặc mất mạng ngay lập tức) => đá ra
static void MKBeat(void){
  if(!gKey.length) return;
  MKCall(@"beat", @{@"key":gKey}, ^(NSDictionary *d, NSString *err){
    if(!d){
      gBad++;
      if(gBad >= 2 || gNetDown || !gVerified) MKKick(@"MẤT KẾT NỐI", @"Không kết nối được server.\nHãy bật mạng để tiếp tục sử dụng.", NO);
      return;
    }
    gBad = 0;
    if([d[@"maint"] boolValue]){ MKKick(d[@"title"] ?: @"BẢO TRÌ", d[@"msg"] ?: @"", YES); return; }
    if(![d[@"ok"] boolValue]){
      [[NSUserDefaults standardUserDefaults] removeObjectForKey:[@"mk_key_" stringByAppendingString:gPage]];
      gKey = nil; gShown = NO; MKKick(@"KEY KHÔNG HỢP LỆ", d[@"msg"] ?: @"Key không hợp lệ", NO);
      if(gVC) gVC.mode = @"kick";
      return;
    }
    if(!gVerified){ gVerified = YES; [gVC done]; }   // đã có mạng + key còn hạn -> mở lại app
  });
}
static void MKStartGuard(void){
  if(gTimer) return;
  gTimer = [NSTimer scheduledTimerWithTimeInterval:20 repeats:YES block:^(NSTimer *t){ if(gKey.length && gWin == nil) MKBeat(); }];
  gMon = nw_path_monitor_create();
  nw_path_monitor_set_queue(gMon, dispatch_get_main_queue());
  nw_path_monitor_set_update_handler(gMon, ^(nw_path_t path){
    BOOL up = nw_path_get_status(path) == nw_path_status_satisfied;
    gNetDown = !up;
    if(!up && gVerified) MKKick(@"MẤT KẾT NỐI", @"Đã tắt mạng.\nHãy bật mạng để tiếp tục sử dụng.", NO);
    else if(up && gKey.length && gWin != nil && !gVerified) MKBeat();   // có mạng lại -> tự kiểm tra và mở app
  });
  nw_path_monitor_start(gMon);
}

__attribute__((constructor)) static void MKInit(void){
  // đọc cấu hình đã được server gắn vào dylib
  NSString *c = [NSString stringWithUTF8String:(const char *)kCfg + 11];
  NSArray *p = [c componentsSeparatedByString:@"|"];
  if(p.count >= 3 && [p[1] length]){ gAPI = p[0]; gPage = p[1]; gToken = p[2]; }
  else { gAPI = DEF_API; gPage = DEF_PAGE; gToken = DEF_TOKEN; }
  struct utsname un; uname(&un);
  gInfo = @{@"dm":[NSString stringWithUTF8String:un.machine] ?: @"", @"os":UIDevice.currentDevice.systemVersion ?: @"",
            @"dn":UIDevice.currentDevice.name ?: @"", @"app":NSBundle.mainBundle.bundleIdentifier ?: @""};
  NSUserDefaults *u = NSUserDefaults.standardUserDefaults;
  gDev = [u stringForKey:@"mk_dev"];
  if(!gDev.length){ gDev = [[[UIDevice currentDevice] identifierForVendor] UUIDString] ?: [[NSUUID UUID] UUIDString]; [u setObject:gDev forKey:@"mk_dev"]; }
  gDev = [[gDev stringByReplacingOccurrencesOfString:@"-" withString:@""] uppercaseString];
  [[NSNotificationCenter defaultCenter] addObserverForName:UIApplicationDidBecomeActiveNotification object:nil queue:NSOperationQueue.mainQueue usingBlock:^(NSNotification *n){
    dispatch_async(dispatch_get_main_queue(), ^{ if(!gShown) MKShow(); else if(gVerified && gWin == nil) MKBeat(); });
  }];
}
