//
//  DesignStyle.swift
//  PartyUI
//
//  Created by lunginspector on 2/12/26.
//

import SwiftUI

public enum cornerRad {
    public static var component: CGFloat {
        if #available(iOS 19.0, *) { return 18 } else { return 12 }
    }
}

public enum spacing {
    public static var creditCell: CGFloat {
        if #available(iOS 19.0, *) { return 14 } else { return 16 }
    }
}
