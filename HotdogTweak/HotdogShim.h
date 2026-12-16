#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// UI 回调：进度状态（主线程回调）
void hd_set_status(void (^status)(NSString *msg));
/// 日志回调
void hd_set_logger(void (^logger)(NSString *line));

/// 后台预热：连接 siriactionsd + 提前扫 inode 表
void hd_prewarm(void);

/// 同步执行完整攻击链并删除 /private/var/mobile/Library/Accounts。
/// 在后台线程调用。返回结果消息。
NSString *hd_delete_accounts(void);

NS_ASSUME_NONNULL_END
