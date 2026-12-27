import CoreGraphics
import CoreImage
import CoreImage.CIFilterBuiltins
import Foundation

public enum QRCodeGenerator {
    private static let context = CIContext()

    public static func makeCGImage(from payload: String, scale: CGFloat = 10.0) -> CGImage? {
        guard !payload.isEmpty else { return nil }
        let filter = CIFilter.qrCodeGenerator()
        filter.message = Data(payload.utf8)
        filter.correctionLevel = "M"

        guard let outputImage = filter.outputImage else { return nil }
        let transformed = outputImage.transformed(by: CGAffineTransform(scaleX: scale, y: scale))
        return context.createCGImage(transformed, from: transformed.extent)
    }
}
