//
//  DOLogCrashViewController.h
//  Dopamine
//
//  Created by tomt000 on 14/02/2024.
//

#import <UIKit/UIKit.h>

NS_ASSUME_NONNULL_BEGIN

@interface DOLogCrashViewController : UIViewController
{
    UITextView *_logView;
}

// When NO, leaving this screen does not terminate the app. Defaults to YES.
@property (nonatomic, assign) BOOL exitOnDismiss;
// Text to show. When nil, the current log record is shown (latest entry first).
@property (nonatomic, copy, nullable) NSString *logText;
// Header title. When nil, the error title is shown.
@property (nonatomic, copy, nullable) NSString *headerText;
// When YES, the text scrolls to the last line when the screen appears.
@property (nonatomic, assign) BOOL scrollToEnd;

- (id)initWithTitle:(NSString*)title;

@end

NS_ASSUME_NONNULL_END
