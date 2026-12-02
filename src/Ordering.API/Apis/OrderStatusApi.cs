using Microsoft.AspNetCore.Http.HttpResults;

public static class OrderStatusApi
{
    public record OrderStatusResponse(int OrderNumber, string Status);

    // The status of an order, for the order tracking widget.
    public static async Task<Results<Ok<OrderStatusResponse>, NotFound>> GetOrderStatusAsync(int orderId, OrderingContext context)
    {
        var order = await context.Orders.FirstOrDefaultAsync(o => o.Id == orderId);
        if (order is null)
        {
            return TypedResults.NotFound();
        }

        return TypedResults.Ok(new OrderStatusResponse(order.Id, order.OrderStatus.ToString()));
    }
}
